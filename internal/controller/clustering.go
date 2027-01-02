package controller

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	piholev1alpha1 "github.com/duchaineo1/pihole-operator/api/v1alpha1"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

const (
	// typeClusteredPihole is True while Pi-hole replicates between the pods itself.
	typeClusteredPihole = "Clustered"

	clusterSecretVolume = "cluster-secret"
	clusterSecretKey    = "cluster_secret"
	clusterSecretPath   = "/etc/pihole/cluster_secret" // #nosec G101 -- a file path, not a credential
	clusterEnabledEnv   = "FTLCONF_cluster_enabled"
	clusterMembersEnv   = "FTLCONF_cluster_members"
	// Pi-hole only reads the secret at startup, so the pods have to follow it.
	clusterSecretHashAnnotation = "pihole-operator.org/cluster-secret-hash"
)

// errClusterUnsupported means that the Pi-hole version has no clustering (v6).
var errClusterUnsupported = stderrors.New("this Pi-hole version does not support clustering; v7 or later is required")

func clusteringEnabled(pihole *piholev1alpha1.Pihole) bool {
	return pihole.Spec.Clustering != nil && pihole.Spec.Clustering.Enabled
}

// isClustered reports whether Pi-hole has confirmed that it replicates between
// the pods. Requesting clustering is not enough: v6 silently ignores the
// settings. A result from before the last spec change does not count either, as
// that change may have replaced the image.
func isClustered(pihole *piholev1alpha1.Pihole) bool {
	condition := meta.FindStatusCondition(pihole.Status.Conditions, typeClusteredPihole)
	return clusteringEnabled(pihole) && condition != nil &&
		condition.Status == metav1.ConditionTrue && condition.ObservedGeneration == pihole.Generation
}

func clusterSecretName(pihole *piholev1alpha1.Pihole) string {
	return pihole.Name + "-cluster-secret"
}

// clusterMembers returns the member list in FTL's environment variable format.
func clusterMembers(pihole *piholev1alpha1.Pihole) string {
	members := make([]string, 0, desiredSize(pihole))
	for i := range desiredSize(pihole) {
		members = append(members, PodBaseURL(pihole.Name, pihole.Namespace, i))
	}
	return strings.Join(members, ";")
}

// reconcileClusterSecret creates the secret that the pods authenticate to each
// other with and returns its hash, or "" when clustering is off.
func (r *PiholeReconciler) reconcileClusterSecret(ctx context.Context, pihole *piholev1alpha1.Pihole) (string, error) {
	if !clusteringEnabled(pihole) {
		return "", nil
	}

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name:      clusterSecretName(pihole),
		Namespace: pihole.Namespace,
	}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		if secret.ResourceVersion != "" && !metav1.IsControlledBy(secret, pihole) {
			return fmt.Errorf("secret %q already exists and is not managed by this Pihole", secret.Name)
		}
		if len(secret.Data[clusterSecretKey]) == 0 {
			random := make([]byte, 32)
			if _, err := cryptorand.Read(random); err != nil {
				return err
			}
			secret.Data = map[string][]byte{clusterSecretKey: []byte(base64.StdEncoding.EncodeToString(random))}
		}
		secret.Labels = map[string]string{
			"app.kubernetes.io/name":       "pihole",
			"app.kubernetes.io/instance":   pihole.Name,
			"app.kubernetes.io/managed-by": "pihole-operator",
		}
		return ctrl.SetControllerReference(pihole, secret, r.Scheme)
	}); err != nil {
		return "", fmt.Errorf("failed to reconcile cluster secret: %w", err)
	}

	sum := sha256.Sum256(secret.Data[clusterSecretKey])
	return hex.EncodeToString(sum[:]), nil
}

// applyClustering configures the pod template for clustering, or removes the
// configuration when secretHash is empty. It reports whether the template changed.
func applyClustering(template *corev1.PodTemplateSpec, pihole *piholev1alpha1.Pihole, secretHash string) bool {
	container := &template.Spec.Containers[0]
	changed := false

	wantEnv := map[string]string{}
	if secretHash != "" {
		wantEnv[clusterEnabledEnv] = "true"
		wantEnv[clusterMembersEnv] = clusterMembers(pihole)
	}
	for _, name := range []string{clusterEnabledEnv, clusterMembersEnv} {
		isEnv := func(e corev1.EnvVar) bool { return e.Name == name }
		want, wanted := wantEnv[name]
		i := slices.IndexFunc(container.Env, isEnv)
		if (i >= 0) == wanted && (i < 0 || container.Env[i].Value == want) {
			continue
		}
		container.Env = slices.DeleteFunc(container.Env, isEnv)
		if wanted {
			container.Env = append(container.Env, corev1.EnvVar{Name: name, Value: want})
		}
		changed = true
	}

	isVolume := func(v corev1.Volume) bool { return v.Name == clusterSecretVolume }
	if slices.ContainsFunc(template.Spec.Volumes, isVolume) != (secretHash != "") {
		template.Spec.Volumes = slices.DeleteFunc(template.Spec.Volumes, isVolume)
		if secretHash != "" {
			template.Spec.Volumes = append(template.Spec.Volumes, corev1.Volume{
				Name: clusterSecretVolume,
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{SecretName: clusterSecretName(pihole)},
				},
			})
		}
		changed = true
	}

	isMount := func(m corev1.VolumeMount) bool { return m.Name == clusterSecretVolume }
	if slices.ContainsFunc(container.VolumeMounts, isMount) != (secretHash != "") {
		container.VolumeMounts = slices.DeleteFunc(container.VolumeMounts, isMount)
		if secretHash != "" {
			container.VolumeMounts = append(container.VolumeMounts, corev1.VolumeMount{
				Name:      clusterSecretVolume,
				MountPath: clusterSecretPath,
				SubPath:   clusterSecretKey,
				ReadOnly:  true,
			})
		}
		changed = true
	}

	return setTemplateAnnotation(template, clusterSecretHashAnnotation, secretHash) || changed
}

// setTemplateAnnotation sets a pod template annotation, or removes it when value
// is empty. It reports whether the template changed.
func setTemplateAnnotation(template *corev1.PodTemplateSpec, key, value string) bool {
	if template.Annotations[key] == value {
		return false
	}
	if value == "" {
		delete(template.Annotations, key)
		return true
	}
	if template.Annotations == nil {
		template.Annotations = map[string]string{}
	}
	template.Annotations[key] = value
	return true
}

// clusterSync identifies the configuration and lists that a node holds.
type clusterSync struct {
	Config struct {
		Hash string `json:"hash"`
	} `json:"config"`
	Gravity struct {
		Hash string `json:"hash"`
	} `json:"gravity"`
}

// ClusterStatusResponse is the part of /api/cluster/status the operator uses.
type ClusterStatusResponse struct {
	Cluster struct {
		Running bool `json:"running"`
		Node    struct {
			Sync clusterSync `json:"sync"`
		} `json:"node"`
		Peers []struct {
			Self      bool        `json:"self"`
			Reachable bool        `json:"reachable"`
			Sync      clusterSync `json:"sync"`
		} `json:"peers"`
	} `json:"cluster"`
}

// inSync returns how many nodes, including the queried one, hold its
// configuration and lists.
func (s *ClusterStatusResponse) inSync() int {
	count := 1
	for _, peer := range s.Cluster.Peers {
		if !peer.Self && peer.Reachable && peer.Sync == s.Cluster.Node.Sync {
			count++
		}
	}
	return count
}

// GetClusterStatus retrieves the cluster state as seen by this pod.
func (c *PiholeAPIClient) GetClusterStatus(ctx context.Context) (*ClusterStatusResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/cluster/status", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-FTL-SID", c.SID)

	resp, err := c.doRequest(req)
	if err != nil {
		return nil, fmt.Errorf("failed to call cluster API: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read cluster status: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errClusterUnsupported
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, newAuthError(resp.StatusCode)
	default:
		return nil, fmt.Errorf("cluster API error: status=%d, body=%s", resp.StatusCode, string(body))
	}

	status := &ClusterStatusResponse{}
	if err := json.Unmarshal(body, status); err != nil {
		return nil, fmt.Errorf("failed to parse cluster status: %w", err)
	}
	return status, nil
}

// updateClusterCondition records in the Pihole status whether Pi-hole replicates
// between the pods. The caller persists the status.
func (r *PiholeReconciler) updateClusterCondition(ctx context.Context, pihole *piholev1alpha1.Pihole, httpClient *http.Client, password string, log logr.Logger) {
	if !clusteringEnabled(pihole) {
		meta.RemoveStatusCondition(&pihole.Status.Conditions, typeClusteredPihole)
		return
	}

	condition := metav1.Condition{
		Type:               typeClusteredPihole,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: pihole.Generation,
	}
	status, err := r.clusterStatus(ctx, pihole, httpClient, password, log)
	switch {
	case stderrors.Is(err, errClusterUnsupported):
		condition.Reason = "Unsupported"
		condition.Message = err.Error() + ". The operator syncs each pod itself."
	case err != nil:
		// Pi-hole restarts briefly after some changes, which does not mean that it
		// left the cluster: keep what was last observed.
		log.Info("Could not fetch cluster status (non-fatal)", "error", err)
		if meta.FindStatusCondition(pihole.Status.Conditions, typeClusteredPihole) != nil {
			return
		}
		condition.Status = metav1.ConditionUnknown
		condition.Reason = "Unreachable"
		condition.Message = "Cluster status is not available yet"
	case !status.Cluster.Running:
		condition.Reason = "NotRunning"
		condition.Message = "Pi-hole has not started clustering. The operator syncs each pod itself."
	default:
		size := int(desiredSize(pihole))
		condition.Status = metav1.ConditionTrue
		condition.Reason = "InSync"
		if status.inSync() < size {
			condition.Reason = "Syncing"
		}
		condition.Message = fmt.Sprintf("%d/%d pods in sync", status.inSync(), size)
	}
	meta.SetStatusCondition(&pihole.Status.Conditions, condition)
}

func (r *PiholeReconciler) clusterStatus(ctx context.Context, pihole *piholev1alpha1.Pihole, httpClient *http.Client, password string, log logr.Logger) (*ClusterStatusResponse, error) {
	ordinal, err := clusterWriterOrdinal(ctx, r.Client, pihole)
	if err != nil {
		return nil, err
	}
	target := newPodTarget(pihole, ordinal, r.BaseURLOverride)

	fetch := func() (*ClusterStatusResponse, error) {
		apiClient := NewPiholeAPIClient(target.BaseURL, password, httpClient)
		sid, err := sharedSIDManager.GetOrAuthenticate(ctx, target.CacheKey, 8*time.Minute, log, func(ctx context.Context) (string, error) {
			if err := apiClient.Authenticate(ctx); err != nil {
				return "", err
			}
			return apiClient.SID, nil
		})
		if err != nil {
			return nil, err
		}
		apiClient.SID = sid
		return apiClient.GetClusterStatus(ctx)
	}

	status, err := fetch()
	if isAuthError(err) {
		sharedSIDManager.Invalidate(target.CacheKey)
		return fetch()
	}
	return status, err
}
