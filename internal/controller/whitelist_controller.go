package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	cachev1alpha1 "github.com/duchaineo1/pihole-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
)

const (
	typeAvailableWhitelist = "Available"
	whitelistFinalizer     = "pihole-operator.org/whitelist-finalizer"
)

// WhitelistReconciler reconciles a Whitelist object
type WhitelistReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	sidCache map[string]*cachedSID
	mu       sync.Mutex

	// BaseURLOverride maps "namespace/name" to a base URL. Used in tests.
	BaseURLOverride map[string]string
}

// WhitelistDomainRequest represents the POST body for /api/domains/allow/exact
type WhitelistDomainRequest struct {
	Domain  string `json:"domain"`
	Comment string `json:"comment,omitempty"`
	Groups  []int  `json:"groups,omitempty"`
	Enabled bool   `json:"enabled"`
}

// WhitelistDomainResponse represents a domain from Pi-hole v6's /api/domains/allow/exact
type WhitelistDomainResponse struct {
	ID           int    `json:"id"`
	Domain       string `json:"domain"`
	Unicode      string `json:"unicode,omitempty"`
	Type         string `json:"type"`
	Kind         string `json:"kind"`
	Comment      string `json:"comment"`
	Groups       []int  `json:"groups"`
	Enabled      bool   `json:"enabled"`
	DateAdded    int64  `json:"date_added"`
	DateModified int64  `json:"date_modified"`
}

// WhitelistDomainsWrapper wraps the Pi-hole v6 domains response
type WhitelistDomainsWrapper struct {
	Domains   []WhitelistDomainResponse `json:"domains"`
	Processed *WhitelistProcessed       `json:"processed,omitempty"`
	Took      float64                   `json:"took"`
}

// WhitelistProcessed contains success/error info from domain additions
type WhitelistProcessed struct {
	Success []WhitelistProcessedItem  `json:"success"`
	Errors  []WhitelistProcessedError `json:"errors"`
}

// WhitelistProcessedItem represents a successfully added domain
type WhitelistProcessedItem struct {
	Item string `json:"item"`
}

// WhitelistProcessedError represents a failed domain addition
type WhitelistProcessedError struct {
	Item  string `json:"item"`
	Error string `json:"error"`
}

// Init initializes the reconciler
func (r *WhitelistReconciler) Init() {
	if r.sidCache == nil {
		r.sidCache = make(map[string]*cachedSID)
	}
}

// httpClientForPihole builds a per-Pihole HTTP client using TLS config from the spec.
// Clients are cached to avoid creating new connection pools on every reconcile.
func (r *WhitelistReconciler) httpClientForPihole(ctx context.Context, pihole *cachev1alpha1.Pihole) (*http.Client, error) {
	caData, err := getCAData(ctx, r.Client, pihole.Namespace, pihole.Spec.TLS)
	if err != nil {
		return nil, err
	}

	return sharedHTTPClientCache.Get(pihole, caData), nil
}

// +kubebuilder:rbac:groups=pihole-operator.org,resources=whitelists,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pihole-operator.org,resources=whitelists/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pihole-operator.org,resources=whitelists/finalizers,verbs=update
// +kubebuilder:rbac:groups=pihole-operator.org,resources=piholes,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch

func (r *WhitelistReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.FromContext(ctx)

	whitelist := &cachev1alpha1.Whitelist{}
	if err := r.Get(ctx, req.NamespacedName, whitelist); err != nil {
		if errors.IsNotFound(err) {
			log.Info("Whitelist resource not found, ignoring")
			return ctrl.Result{}, nil
		}
		log.Error(err, "Failed to get Whitelist")
		return ctrl.Result{}, err
	}

	// Find Piholes in same namespace
	piholeList := &cachev1alpha1.PiholeList{}
	if err := r.List(ctx, piholeList, client.InNamespace(whitelist.Namespace)); err != nil {
		log.Error(err, "Failed to list Piholes")
		return ctrl.Result{}, err
	}

	// Handle deletion before the early return below: a resource whose Pihole is
	// gone must still release its finalizer.
	if !whitelist.ObjectMeta.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(whitelist, whitelistFinalizer) {
			var removeErr error
			for _, pihole := range piholeList.Items {
				password, err := r.getPiholePassword(ctx, &pihole)
				if err != nil {
					log.Error(err, "Failed to get password for removal", "pihole", pihole.Name)
					removeErr = err
					continue
				}

				httpClient, err := r.httpClientForPihole(ctx, &pihole)
				if err != nil {
					log.Error(err, "Failed to build HTTP client for pihole", "pihole", pihole.Name)
					removeErr = err
					continue
				}

				claimed, err := r.claimedDomains(ctx, whitelist, &pihole)
				if err != nil {
					log.Error(err, "Failed to list other whitelists", "pihole", pihole.Name)
					removeErr = err
					continue
				}
				domains := withoutEntries(mergeEntries(whitelist.Status.SyncedDomains, whitelist.Spec.Domains), claimed)
				if len(domains) == 0 {
					continue
				}

				targets, err := podTargets(ctx, r.Client, &pihole, r.BaseURLOverride)
				if err != nil {
					log.Error(err, "Failed to select pods", "pihole", pihole.Name)
					removeErr = err
					continue
				}

				for _, target := range targets {
					if err := r.removeWhitelistFromPod(ctx, httpClient, target.BaseURL, password, target.CacheKey, domains, log); err != nil {
						log.Error(err, "Failed to remove whitelist", "pihole", pihole.Name, "pod", target.Ordinal)
						removeErr = err
					}
				}
			}
			if retryRemoval(whitelist.DeletionTimestamp, removeErr) {
				return ctrl.Result{RequeueAfter: syncRetryInterval}, nil
			}
			controllerutil.RemoveFinalizer(whitelist, whitelistFinalizer)
			if err := r.Update(ctx, whitelist); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	if len(piholeList.Items) == 0 {
		log.Info("No Pihole instances found", "namespace", whitelist.Namespace)
		meta.SetStatusCondition(&whitelist.Status.Conditions, metav1.Condition{
			Type:    typeAvailableWhitelist,
			Status:  metav1.ConditionFalse,
			Reason:  "NoPihole",
			Message: "No Pihole instance found in namespace",
		})
		_ = r.Status().Update(ctx, whitelist)
		return ctrl.Result{RequeueAfter: 1 * time.Minute}, nil
	}

	// Add finalizer
	if !controllerutil.ContainsFinalizer(whitelist, whitelistFinalizer) {
		// Patch rather than update: an update leaves out "enabled: false", which
		// the API server then defaults to true.
		original := whitelist.DeepCopy()
		controllerutil.AddFinalizer(whitelist, whitelistFinalizer)
		if err := r.Patch(ctx, whitelist, client.MergeFromWithOptions(original, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Initialize status
	if len(whitelist.Status.Conditions) == 0 {
		meta.SetStatusCondition(&whitelist.Status.Conditions, metav1.Condition{
			Type:    typeAvailableWhitelist,
			Status:  metav1.ConditionUnknown,
			Reason:  "Reconciling",
			Message: "Starting reconciliation",
		})
		_ = r.Status().Update(ctx, whitelist)
	}

	// Record the domains before writing them, so that one that is removed from the
	// spec later is known even if this sync is interrupted.
	if merged := mergeEntries(whitelist.Status.SyncedDomains, whitelist.Spec.Domains); len(merged) != len(whitelist.Status.SyncedDomains) {
		whitelist.Status.SyncedDomains = merged
		if err := r.Status().Update(ctx, whitelist); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Apply to all Pihole pods
	successCount := 0
	var lastError error
	for _, pihole := range piholeList.Items {
		password, err := r.getPiholePassword(ctx, &pihole)
		if err != nil {
			log.Error(err, "Failed to get password", "pihole", pihole.Name)
			lastError = err
			continue
		}

		httpClient, err := r.httpClientForPihole(ctx, &pihole)
		if err != nil {
			log.Error(err, "Failed to build HTTP client for pihole", "pihole", pihole.Name)
			lastError = err
			continue
		}

		claimed, err := r.claimedDomains(ctx, whitelist, &pihole)
		if err != nil {
			log.Error(err, "Failed to list other whitelists", "pihole", pihole.Name)
			lastError = err
			continue
		}
		dropped := withoutEntries(whitelist.Status.SyncedDomains, whitelist.Spec.Domains, claimed)

		targets, err := podTargets(ctx, r.Client, &pihole, r.BaseURLOverride)
		if err != nil {
			log.Error(err, "Failed to select pods", "pihole", pihole.Name)
			lastError = err
			continue
		}

		for _, target := range targets {
			if err := r.applyWhitelistToPod(ctx, httpClient, target.BaseURL, password, target.CacheKey, whitelist, dropped, log); err != nil {
				log.Error(err, "Failed to apply whitelist", "pihole", pihole.Name, "pod", target.Ordinal)
				lastError = err
			} else {
				successCount++
			}
		}
	}

	condition, requeueAfter := syncOutcome(typeAvailableWhitelist, successCount, countTargetPods(piholeList.Items),
		lastError, 5*time.Minute)
	meta.SetStatusCondition(&whitelist.Status.Conditions, condition)
	if lastError == nil {
		now := metav1.Now()
		whitelist.Status.LastSyncTime = &now
		whitelist.Status.SyncedDomains = whitelist.Spec.Domains
		domainsCount := len(whitelist.Spec.Domains)
		if domainsCount > math.MaxInt32 {
			domainsCount = math.MaxInt32
		}
		whitelist.Status.DomainsCount = int32(domainsCount)
	}

	_ = r.Status().Update(ctx, whitelist)

	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

// authenticatePihole authenticates with Pi-hole and returns a session ID
func (r *WhitelistReconciler) authenticatePihole(ctx context.Context, httpClient *http.Client, baseURL, password string, log logr.Logger) (string, error) {
	authURL := fmt.Sprintf("%s/api/auth", baseURL)

	authReq := map[string]string{"password": password}
	jsonData, err := json.Marshal(authReq)
	if err != nil {
		return "", fmt.Errorf("failed to marshal auth request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", authURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return "", fmt.Errorf("failed to create auth request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	log.Info("Authenticating with Pi-hole", "url", authURL)

	resp, err := doValidatedHTTPRequest(httpClient, req, true)
	if err != nil {
		return "", fmt.Errorf("auth request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read auth response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("auth failed: status=%d, body=%s", resp.StatusCode, string(body))
	}

	var authResp PiholeAuthResponse
	if err := json.Unmarshal(body, &authResp); err != nil {
		return "", fmt.Errorf("failed to parse auth response: %w, body=%s", err, string(body))
	}

	if !authResp.Session.Valid || authResp.Session.SID == "" {
		return "", fmt.Errorf("invalid session: valid=%v, sid=%s, msg=%s",
			authResp.Session.Valid, authResp.Session.SID, authResp.Session.Message)
	}

	return authResp.Session.SID, nil
}

// getSID gets or refreshes a session ID
func (r *WhitelistReconciler) getSID(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, log logr.Logger) (string, error) {
	return sharedSIDManager.GetOrAuthenticate(ctx, cacheKey, 8*time.Minute, log, func(ctx context.Context) (string, error) {
		sid, err := r.authenticatePihole(ctx, httpClient, baseURL, password, log)
		if err != nil {
			return "", err
		}
		if len(sid) >= 8 {
			log.Info("Successfully authenticated", "sid", sid[:8]+"...")
		} else {
			log.Info("Successfully authenticated")
		}
		return sid, nil
	})
}

// getPiholePassword retrieves the admin password for a Pihole instance.
func (r *WhitelistReconciler) getPiholePassword(ctx context.Context, pihole *cachev1alpha1.Pihole) (string, error) {
	secretName := piholeAdminSecretName(pihole)

	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: pihole.Namespace}, secret); err != nil {
		return "", fmt.Errorf("failed to get secret: %w", err)
	}

	password := string(secret.Data["password"])
	if password == "" {
		return "", fmt.Errorf("password not found in secret")
	}
	return password, nil
}

func (r *WhitelistReconciler) applyWhitelistToPod(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, whitelist *cachev1alpha1.Whitelist, dropped []string, log logr.Logger) error {
	defer lockPodLists(cacheKey)()

	err := r.applyWhitelistToPodImpl(ctx, httpClient, baseURL, password, cacheKey, whitelist, dropped, log)
	if err != nil && isAuthError(err) {
		log.Info("Auth error detected in applyWhitelistToPod, invalidating SID and retrying")
		sharedSIDManager.Invalidate(cacheKey)
		return r.applyWhitelistToPodImpl(ctx, httpClient, baseURL, password, cacheKey, whitelist, dropped, log)
	}
	return err
}

func (r *WhitelistReconciler) applyWhitelistToPodImpl(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, whitelist *cachev1alpha1.Whitelist, dropped []string, log logr.Logger) error {
	sid, err := r.getSID(ctx, httpClient, baseURL, password, cacheKey, log)
	if err != nil {
		return fmt.Errorf("failed to get SID: %w", err)
	}

	// Get existing allow-list domains
	existingDomains, err := r.getWhitelistDomains(ctx, httpClient, baseURL, sid, log)
	if err != nil {
		if isAuthError(err) {
			return err // Will be caught and retried by wrapper
		}
		log.Error(err, "Failed to get existing whitelist domains, will try to add anyway")
		existingDomains = []WhitelistDomainResponse{}
	}

	// Apply each domain
	for _, domain := range whitelist.Spec.Domains {
		found := false
		for _, existing := range existingDomains {
			if existing.Domain == domain {
				log.Info("Whitelist domain already exists", "domain", domain, "id", existing.ID)
				found = true
				if existing.Enabled != whitelist.Spec.Enabled {
					if err := r.updateWhitelistDomain(ctx, httpClient, baseURL, sid, domain, whitelist, log); err != nil {
						return fmt.Errorf("failed to update domain %s: %w", domain, err)
					}
				}
				break
			}
		}

		if !found {
			if err := r.addWhitelistDomain(ctx, httpClient, baseURL, sid, domain, whitelist, log); err != nil {
				return fmt.Errorf("failed to add domain %s: %w", domain, err)
			}
		}
	}

	return r.deleteWhitelistDomains(ctx, httpClient, baseURL, sid, dropped, log)
}

// getWhitelistDomains retrieves current allow-list domains from Pi-hole
func (r *WhitelistReconciler) getWhitelistDomains(ctx context.Context, httpClient *http.Client, baseURL, sid string, log logr.Logger) ([]WhitelistDomainResponse, error) {
	url := fmt.Sprintf("%s/api/domains/allow/exact", baseURL)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-FTL-SID", sid)

	resp, err := doValidatedHTTPRequest(httpClient, req, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, newAuthError(resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get domains failed: status=%d, body=%s", resp.StatusCode, string(body))
	}

	// Try to parse as wrapped response first
	var wrapper WhitelistDomainsWrapper
	if err := json.Unmarshal(body, &wrapper); err == nil {
		return wrapper.Domains, nil
	}

	// Fallback: try direct array
	var domains []WhitelistDomainResponse
	if err := json.Unmarshal(body, &domains); err != nil {
		log.Error(err, "Failed to parse domains response", "body", string(body))
		return nil, fmt.Errorf("failed to parse domains: %w", err)
	}

	return domains, nil
}

// addWhitelistDomain adds a single domain to the allow list
func (r *WhitelistReconciler) addWhitelistDomain(ctx context.Context, httpClient *http.Client, baseURL, sid, domain string, whitelist *cachev1alpha1.Whitelist, log logr.Logger) error {
	url := fmt.Sprintf("%s/api/domains/allow/exact", baseURL)

	domainReq := WhitelistDomainRequest{
		Domain:  domain,
		Comment: fmt.Sprintf("%s (managed)", whitelist.Spec.Description),
		Groups:  []int{0},
		Enabled: whitelist.Spec.Enabled,
	}

	jsonData, err := json.Marshal(domainReq)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer(jsonData))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-FTL-SID", sid)

	log.Info("Adding whitelist domain", "domain", domain)

	resp, err := doValidatedHTTPRequest(httpClient, req, true)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusTooManyRequests {
		log.Info("Rate limited, will retry", "status", resp.StatusCode)
		time.Sleep(2 * time.Second)
		return fmt.Errorf("rate limited")
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return newAuthError(resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("add failed: status=%d, body=%s", resp.StatusCode, string(body))
	}

	if err := checkProcessed(body); err != nil {
		return err
	}

	log.Info("Successfully added whitelist domain", "domain", domain, "status", resp.StatusCode)
	return nil
}

// updateWhitelistDomain updates a domain that is already on the allow list
func (r *WhitelistReconciler) updateWhitelistDomain(ctx context.Context, httpClient *http.Client, baseURL, sid, domain string, whitelist *cachev1alpha1.Whitelist, log logr.Logger) error {
	jsonData, err := json.Marshal(WhitelistDomainRequest{
		Domain:  domain,
		Comment: fmt.Sprintf("%s (managed)", whitelist.Spec.Description),
		Groups:  []int{0},
		Enabled: whitelist.Spec.Enabled,
	})
	if err != nil {
		return err
	}

	url := fmt.Sprintf("%s/api/domains/allow/exact/%s", baseURL, urlEncode(domain))
	req, err := http.NewRequestWithContext(ctx, "PUT", url, bytes.NewBuffer(jsonData))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-FTL-SID", sid)

	resp, err := doValidatedHTTPRequest(httpClient, req, true)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		if err := checkProcessed(body); err != nil {
			return err
		}
		log.Info("Updated whitelist domain", "domain", domain, "enabled", whitelist.Spec.Enabled)
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return newAuthError(resp.StatusCode)
	}
	return fmt.Errorf("update failed: status=%d", resp.StatusCode)
}

// removeWhitelistFromPod removes whitelist domains from a single Pi-hole pod
func (r *WhitelistReconciler) removeWhitelistFromPod(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, domains []string, log logr.Logger) error {
	defer lockPodLists(cacheKey)()

	err := r.removeWhitelistFromPodImpl(ctx, httpClient, baseURL, password, cacheKey, domains, log)
	if err != nil && isAuthError(err) {
		sharedSIDManager.Invalidate(cacheKey)
		return r.removeWhitelistFromPodImpl(ctx, httpClient, baseURL, password, cacheKey, domains, log)
	}
	return err
}

func (r *WhitelistReconciler) removeWhitelistFromPodImpl(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, domains []string, log logr.Logger) error {
	sid, err := r.getSID(ctx, httpClient, baseURL, password, cacheKey, log)
	if err != nil {
		return fmt.Errorf("failed to get SID: %w", err)
	}

	return r.deleteWhitelistDomains(ctx, httpClient, baseURL, sid, domains, log)
}

// deleteWhitelistDomains deletes domains from Pi-hole's allow list
func (r *WhitelistReconciler) deleteWhitelistDomains(ctx context.Context, httpClient *http.Client, baseURL, sid string, domains []string, log logr.Logger) error {
	for _, domain := range domains {
		deleteURL := fmt.Sprintf("%s/api/domains/allow/exact/%s", baseURL, urlEncode(domain))
		req, err := http.NewRequestWithContext(ctx, "DELETE", deleteURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("X-FTL-SID", sid)
		req.Header.Set("Accept", "application/json")

		resp, err := doValidatedHTTPRequest(httpClient, req, true)
		if err != nil {
			return fmt.Errorf("failed to delete domain %s: %w", domain, err)
		}
		resp.Body.Close()
		if err := checkRemoved(resp); err != nil {
			return fmt.Errorf("failed to delete domain %s: %w", domain, err)
		}

		log.Info("Deleted whitelist domain", "domain", domain, "status", resp.StatusCode)
	}

	return nil
}

// claimedDomains returns the domains that other Whitelists want on the given Pihole.
func (r *WhitelistReconciler) claimedDomains(ctx context.Context, whitelist *cachev1alpha1.Whitelist, pihole *cachev1alpha1.Pihole) ([]string, error) {
	whitelists := &cachev1alpha1.WhitelistList{}
	if err := r.List(ctx, whitelists, client.InNamespace(pihole.Namespace)); err != nil {
		return nil, err
	}
	var claimed []string
	for _, other := range whitelists.Items {
		if other.UID != whitelist.UID && other.DeletionTimestamp.IsZero() {
			claimed = append(claimed, other.Spec.Domains...)
		}
	}
	return claimed, nil
}

// SetupWithManager sets up the controller
func (r *WhitelistReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.Init()
	return ctrl.NewControllerManagedBy(mgr).
		For(&cachev1alpha1.Whitelist{}, builder.WithPredicates(ignoreStatusUpdates())).
		Complete(r)
}
