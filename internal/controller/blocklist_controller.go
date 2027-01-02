package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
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
	typeAvailableBlocklist = "Available"
	blocklistFinalizer     = "pihole-operator.org/blocklist-finalizer"
)

// BlocklistReconciler reconciles a Blocklist object
type BlocklistReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	sidCache map[string]*cachedSID
	mu       sync.Mutex

	// BaseURLOverride maps "namespace/name" to a base URL. Used in tests to
	// point at an httptest server instead of the in-cluster service URL.
	BaseURLOverride map[string]string
}

// cachedSID stores session information
type cachedSID struct {
	SID      string
	Obtained time.Time
	Valid    time.Duration
}

// PiholeAuthResponse is the response from Pi-hole auth endpoint
type PiholeAuthResponse struct {
	Session struct {
		Valid    bool   `json:"valid"`
		SID      string `json:"sid"`
		Message  string `json:"message,omitempty"`
		Validity int    `json:"validity"` // seconds
	} `json:"session"`
}

// PiholeListRequest represents a blocklist entry
type PiholeListRequest struct {
	Address string `json:"address"`
	Comment string `json:"comment,omitempty"`
	Groups  []int  `json:"groups,omitempty"`
	Enabled bool   `json:"enabled"`
}

// PiholeListResponse represents a blocklist from Pi-hole
type PiholeListResponse struct {
	ID      int    `json:"id"`
	Address string `json:"address"`
	Enabled bool   `json:"enabled"`
	Comment string `json:"comment"`
	// Status is how the last gravity run handled the list. 0 means that gravity
	// has not processed it yet.
	Status *int `json:"status,omitempty"`
}

// PiholeListsWrapper wraps the lists response
type PiholeListsWrapper struct {
	Lists []PiholeListResponse `json:"lists"`
}

// Init initializes the reconciler
func (r *BlocklistReconciler) Init() {
	if r.sidCache == nil {
		r.sidCache = make(map[string]*cachedSID)
	}
}

// httpClientForPihole builds a per-Pihole HTTP client using TLS config from the spec.
// Clients are cached to avoid creating new connection pools on every reconcile.
func (r *BlocklistReconciler) httpClientForPihole(ctx context.Context, pihole *cachev1alpha1.Pihole) (*http.Client, error) {
	caData, err := getCAData(ctx, r.Client, pihole.Namespace, pihole.Spec.TLS)
	if err != nil {
		return nil, err
	}

	return sharedHTTPClientCache.Get(pihole, caData), nil
}

// +kubebuilder:rbac:groups=pihole-operator.org,resources=blocklists,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pihole-operator.org,resources=blocklists/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pihole-operator.org,resources=blocklists/finalizers,verbs=update
// +kubebuilder:rbac:groups=pihole-operator.org,resources=piholes,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch

func (r *BlocklistReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.FromContext(ctx)

	blocklist := &cachev1alpha1.Blocklist{}
	if err := r.Get(ctx, req.NamespacedName, blocklist); err != nil {
		if errors.IsNotFound(err) {
			log.Info("Blocklist resource not found, ignoring")
			return ctrl.Result{}, nil
		}
		log.Error(err, "Failed to get Blocklist")
		return ctrl.Result{}, err
	}

	// Find Piholes across target namespaces
	piholes, err := listPiholesForNamespaces(ctx, r.Client, blocklist.Namespace, blocklist.Spec.TargetNamespaces)
	if err != nil {
		log.Error(err, "Failed to list Piholes")
		return ctrl.Result{}, err
	}

	// Handle deletion before the early return below: a resource whose Pihole is
	// gone must still release its finalizer.
	if !blocklist.ObjectMeta.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(blocklist, blocklistFinalizer) {
			var removeErr error
			for _, pihole := range piholes {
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

				claimed, err := r.claimedSources(ctx, blocklist, &pihole)
				if err != nil {
					log.Error(err, "Failed to list other blocklists", "pihole", pihole.Name)
					removeErr = err
					continue
				}
				sources := withoutEntries(mergeEntries(blocklist.Status.SyncedSources, blocklist.Spec.Sources), claimed)
				if len(sources) == 0 {
					continue
				}

				targets, err := podTargets(ctx, r.Client, &pihole, r.BaseURLOverride)
				if err != nil {
					log.Error(err, "Failed to select pods", "pihole", pihole.Name)
					removeErr = err
					continue
				}

				for _, target := range targets {
					if err := r.removeBlocklistFromPod(ctx, httpClient, target.BaseURL, password, target.CacheKey, sources, log); err != nil {
						log.Error(err, "Failed to remove blocklist", "pihole", pihole.Name, "pod", target.Ordinal)
						removeErr = err
					}
				}
			}
			if retryRemoval(blocklist.DeletionTimestamp, removeErr) {
				return ctrl.Result{RequeueAfter: syncRetryInterval}, nil
			}
			controllerutil.RemoveFinalizer(blocklist, blocklistFinalizer)
			if err := r.Update(ctx, blocklist); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	if len(piholes) == 0 {
		log.Info("No Pihole instances found", "namespace", blocklist.Namespace)
		meta.SetStatusCondition(&blocklist.Status.Conditions, metav1.Condition{
			Type:    typeAvailableBlocklist,
			Status:  metav1.ConditionFalse,
			Reason:  "NoPihole",
			Message: "No Pihole instance found in namespace",
		})
		_ = r.Status().Update(ctx, blocklist)
		return ctrl.Result{RequeueAfter: 1 * time.Minute}, nil
	}

	// Add finalizer
	if !controllerutil.ContainsFinalizer(blocklist, blocklistFinalizer) {
		// Patch rather than update: an update leaves out "enabled: false", which
		// the API server then defaults to true.
		original := blocklist.DeepCopy()
		controllerutil.AddFinalizer(blocklist, blocklistFinalizer)
		if err := r.Patch(ctx, blocklist, client.MergeFromWithOptions(original, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Initialize status
	if len(blocklist.Status.Conditions) == 0 {
		meta.SetStatusCondition(&blocklist.Status.Conditions, metav1.Condition{
			Type:    typeAvailableBlocklist,
			Status:  metav1.ConditionUnknown,
			Reason:  "Reconciling",
			Message: "Starting reconciliation",
		})
		_ = r.Status().Update(ctx, blocklist)
	}

	// Record the sources before writing them, so that one that is removed from the
	// spec later is known even if this sync is interrupted.
	if merged := mergeEntries(blocklist.Status.SyncedSources, blocklist.Spec.Sources); len(merged) != len(blocklist.Status.SyncedSources) {
		blocklist.Status.SyncedSources = merged
		if err := r.Status().Update(ctx, blocklist); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Apply to all Pihole pods
	successCount := 0
	var lastError error
	for _, pihole := range piholes {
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

		claimed, err := r.claimedSources(ctx, blocklist, &pihole)
		if err != nil {
			log.Error(err, "Failed to list other blocklists", "pihole", pihole.Name)
			lastError = err
			continue
		}
		dropped := withoutEntries(blocklist.Status.SyncedSources, blocklist.Spec.Sources, claimed)

		targets, err := podTargets(ctx, r.Client, &pihole, r.BaseURLOverride)
		if err != nil {
			log.Error(err, "Failed to select pods", "pihole", pihole.Name)
			lastError = err
			continue
		}

		for _, target := range targets {
			if err := r.applyBlocklistToPod(ctx, httpClient, target.BaseURL, password, target.CacheKey, blocklist, dropped, log); err != nil {
				log.Error(err, "Failed to apply blocklist", "pihole", pihole.Name, "pod", target.Ordinal)
				lastError = err
			} else {
				successCount++
			}
		}
	}

	condition, requeueAfter := syncOutcome(typeAvailableBlocklist, successCount, countTargetPods(piholes),
		lastError, time.Duration(blocklist.Spec.SyncInterval)*time.Minute)
	meta.SetStatusCondition(&blocklist.Status.Conditions, condition)
	if lastError == nil {
		now := metav1.Now()
		blocklist.Status.LastSyncTime = &now
		blocklist.Status.SyncedSources = blocklist.Spec.Sources
	}

	_ = r.Status().Update(ctx, blocklist)

	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

// authenticatePihole authenticates with Pi-hole and returns a session ID
func (r *BlocklistReconciler) authenticatePihole(ctx context.Context, httpClient *http.Client, baseURL, password string, log logr.Logger) (string, error) {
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

	log.Info("Auth response", "status", resp.StatusCode, "body", string(body))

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
func (r *BlocklistReconciler) getSID(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, log logr.Logger) (string, error) {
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

// piholeAdminSecretName returns the admin secret name from status, falling back to the default name.
func piholeAdminSecretName(pihole *cachev1alpha1.Pihole) string {
	if pihole.Status.AdminPasswordSecret != "" {
		return pihole.Status.AdminPasswordSecret
	}
	return pihole.Name + "-admin"
}

// getPiholePassword retrieves the admin password for a Pihole instance.
func (r *BlocklistReconciler) getPiholePassword(ctx context.Context, pihole *cachev1alpha1.Pihole) (string, error) {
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

func (r *BlocklistReconciler) applyBlocklistToPod(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, blocklist *cachev1alpha1.Blocklist, dropped []string, log logr.Logger) error {
	defer lockPodLists(cacheKey)()

	err := r.applyBlocklistToPodImpl(ctx, httpClient, baseURL, password, cacheKey, blocklist, dropped, log)
	if err != nil && isAuthError(err) {
		log.Info("Auth error detected in applyBlocklistToPod, invalidating SID and retrying")
		sharedSIDManager.Invalidate(cacheKey)
		return r.applyBlocklistToPodImpl(ctx, httpClient, baseURL, password, cacheKey, blocklist, dropped, log)
	}
	return err
}

func (r *BlocklistReconciler) applyBlocklistToPodImpl(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, blocklist *cachev1alpha1.Blocklist, dropped []string, log logr.Logger) error {
	// Get session
	sid, err := r.getSID(ctx, httpClient, baseURL, password, cacheKey, log)
	if err != nil {
		return fmt.Errorf("failed to get SID: %w", err)
	}

	// Get existing lists
	existingLists, err := r.getBlocklists(ctx, httpClient, baseURL, sid, log)
	if err != nil {
		if isAuthError(err) {
			return err // Will be caught and retried by wrapper
		}
		log.Error(err, "Failed to get existing lists, will try to add anyway")
		existingLists = []PiholeListResponse{}
	}

	// Track if we made any changes
	modified := false

	// Apply each source
	for _, source := range blocklist.Spec.Sources {
		// Check if already exists
		found := false
		for _, existing := range existingLists {
			if existing.Address == source {
				log.Info("Blocklist source already exists", "source", source, "id", existing.ID)
				found = true

				// Check if we need to update enabled status
				if existing.Enabled != blocklist.Spec.Enabled {
					log.Info("Updating blocklist enabled status", "source", source, "enabled", blocklist.Spec.Enabled)
					if err := r.updateBlocklistSource(ctx, httpClient, baseURL, sid, source, blocklist, log); err != nil {
						return fmt.Errorf("failed to update source %s: %w", source, err)
					}
					modified = true
				} else if existing.Enabled && existing.Status != nil && *existing.Status == 0 {
					// Added earlier, but gravity failed or was interrupted.
					log.Info("Blocklist source was never processed by gravity", "source", source)
					modified = true
				}
				break
			}
		}

		if !found {
			if err := r.addBlocklistSource(ctx, httpClient, baseURL, sid, source, blocklist, log); err != nil {
				return fmt.Errorf("failed to add source %s: %w", source, err)
			}
			modified = true
		}
	}

	if len(dropped) > 0 {
		if err := r.deleteBlocklistSources(ctx, httpClient, baseURL, sid, dropped, log); err != nil {
			return err
		}
		// Even if they were gone already: gravity may have failed after that.
		modified = true
	}

	// Reload gravity if we made changes
	if modified {
		if err := r.reloadGravity(ctx, httpClient, baseURL, sid, log); err != nil {
			return fmt.Errorf("failed to reload gravity: %w", err)
		}
	} else {
		log.Info("No changes needed, skipping gravity reload")
	}

	return nil
}

// getBlocklists retrieves current blocklists from Pi-hole
func (r *BlocklistReconciler) getBlocklists(ctx context.Context, httpClient *http.Client, baseURL, sid string, log logr.Logger) ([]PiholeListResponse, error) {
	url := fmt.Sprintf("%s/api/lists?type=block", baseURL)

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
		return nil, fmt.Errorf("get lists failed: status=%d, body=%s", resp.StatusCode, string(body))
	}

	// Try to parse as wrapped response first
	var wrapper PiholeListsWrapper
	if err := json.Unmarshal(body, &wrapper); err == nil && len(wrapper.Lists) > 0 {
		return wrapper.Lists, nil
	}

	// Fallback: try direct array
	var lists []PiholeListResponse
	if err := json.Unmarshal(body, &lists); err != nil {
		// Log the actual response for debugging
		log.Error(err, "Failed to parse lists response", "body", string(body))
		return nil, fmt.Errorf("failed to parse lists: %w", err)
	}

	return lists, nil
}

// addBlocklistSource adds a single blocklist source
func (r *BlocklistReconciler) addBlocklistSource(ctx context.Context, httpClient *http.Client, baseURL, sid, source string, blocklist *cachev1alpha1.Blocklist, log logr.Logger) error {
	url := fmt.Sprintf("%s/api/lists?type=block", baseURL)

	listReq := PiholeListRequest{
		Address: source,
		Comment: fmt.Sprintf("%s (managed)", blocklist.Spec.Description),
		Groups:  []int{0},
		Enabled: blocklist.Spec.Enabled,
	}

	jsonData, err := json.Marshal(listReq)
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

	log.Info("Adding blocklist source", "source", source)

	resp, err := doValidatedHTTPRequest(httpClient, req, true)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return newAuthError(resp.StatusCode)
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		log.Info("Rate limited, will retry", "status", resp.StatusCode)
		time.Sleep(2 * time.Second)
		return fmt.Errorf("rate limited")
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("add failed: status=%d, body=%s", resp.StatusCode, string(body))
	}

	if err := checkProcessed(body); err != nil {
		return err
	}

	log.Info("Successfully added source", "source", source, "status", resp.StatusCode)
	return nil
}

// blocklistURL returns the API URL of a single blocklist. Pi-hole identifies lists
// by address and type; the numeric ID in its responses is not accepted.
func blocklistURL(baseURL, source string) string {
	return fmt.Sprintf("%s/api/lists/%s?type=block", baseURL, urlEncode(source))
}

// updateBlocklistSource updates an existing blocklist source
func (r *BlocklistReconciler) updateBlocklistSource(ctx context.Context, httpClient *http.Client, baseURL, sid, source string, blocklist *cachev1alpha1.Blocklist, log logr.Logger) error {
	url := blocklistURL(baseURL, source)

	listReq := PiholeListRequest{
		Address: source,
		Comment: fmt.Sprintf("%s (managed)", blocklist.Spec.Description),
		Groups:  []int{0},
		Enabled: blocklist.Spec.Enabled,
	}

	jsonData, err := json.Marshal(listReq)
	if err != nil {
		return err
	}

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

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return newAuthError(resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("update failed: status=%d, body=%s", resp.StatusCode, string(body))
	}

	if err := checkProcessed(body); err != nil {
		return err
	}

	log.Info("Successfully updated source", "source", source)
	return nil
}

// reloadGravity triggers Pi-hole gravity to update blocklists
func (r *BlocklistReconciler) reloadGravity(ctx context.Context, httpClient *http.Client, baseURL, sid string, log logr.Logger) error {
	url := fmt.Sprintf("%s/api/action/gravity", baseURL)

	req, err := http.NewRequestWithContext(ctx, "POST", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create gravity request: %w", err)
	}

	req.Header.Set("Accept", "text/plain")
	req.Header.Set("X-FTL-SID", sid)

	log.Info("Triggering gravity reload")

	gravityClient := *httpClient // shares the connection pool
	gravityClient.Timeout = gravityTimeout
	resp, err := doValidatedHTTPRequest(&gravityClient, req, true)
	if err != nil {
		return fmt.Errorf("gravity request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return newAuthError(resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("gravity reload failed: status=%d, body=%s", resp.StatusCode, string(body))
	}

	log.Info("Gravity reload triggered successfully", "status", resp.StatusCode, "response", string(body))
	return nil
}

// removeBlocklistFromPod removes blocklist sources from a single Pi-hole pod
func (r *BlocklistReconciler) removeBlocklistFromPod(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, sources []string, log logr.Logger) error {
	defer lockPodLists(cacheKey)()

	err := r.removeBlocklistFromPodImpl(ctx, httpClient, baseURL, password, cacheKey, sources, log)
	if err != nil && isAuthError(err) {
		sharedSIDManager.Invalidate(cacheKey)
		return r.removeBlocklistFromPodImpl(ctx, httpClient, baseURL, password, cacheKey, sources, log)
	}
	return err
}

func (r *BlocklistReconciler) removeBlocklistFromPodImpl(ctx context.Context, httpClient *http.Client, baseURL, password, cacheKey string, sources []string, log logr.Logger) error {
	sid, err := r.getSID(ctx, httpClient, baseURL, password, cacheKey, log)
	if err != nil {
		return fmt.Errorf("failed to get SID: %w", err)
	}

	if err := r.deleteBlocklistSources(ctx, httpClient, baseURL, sid, sources, log); err != nil {
		return err
	}

	// Domains stay blocked until gravity runs. Run it even if no source was left
	// to delete: an earlier attempt may have failed after deleting them.
	return r.reloadGravity(ctx, httpClient, baseURL, sid, log)
}

// deleteBlocklistSources deletes sources from Pi-hole. Gravity has to run afterwards.
func (r *BlocklistReconciler) deleteBlocklistSources(ctx context.Context, httpClient *http.Client, baseURL, sid string, sources []string, log logr.Logger) error {
	for _, source := range sources {
		req, err := http.NewRequestWithContext(ctx, "DELETE", blocklistURL(baseURL, source), nil)
		if err != nil {
			return err
		}
		req.Header.Set("X-FTL-SID", sid)

		resp, err := doValidatedHTTPRequest(httpClient, req, true)
		if err != nil {
			return fmt.Errorf("failed to delete source %s: %w", source, err)
		}
		resp.Body.Close()
		if err := checkRemoved(resp); err != nil {
			return fmt.Errorf("failed to delete source %s: %w", source, err)
		}
		log.Info("Deleted blocklist source", "source", source, "status", resp.StatusCode)
	}
	return nil
}

// claimedSources returns the sources that other Blocklists want on the given Pihole.
func (r *BlocklistReconciler) claimedSources(ctx context.Context, blocklist *cachev1alpha1.Blocklist, pihole *cachev1alpha1.Pihole) ([]string, error) {
	blocklists := &cachev1alpha1.BlocklistList{}
	if err := r.List(ctx, blocklists); err != nil {
		return nil, err
	}
	var claimed []string
	for _, other := range blocklists.Items {
		if other.UID == blocklist.UID || !other.DeletionTimestamp.IsZero() {
			continue
		}
		namespaces := other.Spec.TargetNamespaces
		if len(namespaces) == 0 {
			namespaces = []string{other.Namespace}
		}
		if slices.Contains(namespaces, "*") || slices.Contains(namespaces, pihole.Namespace) {
			claimed = append(claimed, other.Spec.Sources...)
		}
	}
	return claimed, nil
}

// SetupWithManager sets up the controller
func (r *BlocklistReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.Init()
	return ctrl.NewControllerManagedBy(mgr).
		For(&cachev1alpha1.Blocklist{}, builder.WithPredicates(ignoreStatusUpdates())).
		Complete(r)
}
