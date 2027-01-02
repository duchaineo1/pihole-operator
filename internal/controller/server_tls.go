package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	piholev1alpha1 "github.com/duchaineo1/pihole-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	serverTLSVolume    = "server-tls"
	serverTLSMountPath = "/etc/pihole/tls"
	serverTLSPEMKey    = "tls.pem"
	serverTLSCertEnv   = "FTLCONF_webserver_tls_cert"
	// Set by earlier operator versions. FTL has no such setting; it is only
	// referenced so that it gets removed from existing StatefulSets.
	serverTLSLegacyKeyEnv = "FTLCONF_webserver_tls_key"
	// Changes with the certificate so that a renewal rolls the pods: FTL v6 only
	// reads the certificate at startup.
	serverTLSHashAnnotation = "pihole-operator.org/server-tls-hash"
)

// serverTLSSecretName is the operator-managed Secret holding the combined PEM.
func serverTLSSecretName(pihole *piholev1alpha1.Pihole) string {
	return pihole.Name + "-server-tls-pem"
}

// combinedPEM joins the certificate chain and private key into the single PEM
// file FTL requires. A certKey that already holds both (such as cert-manager's
// tls-combined.pem) is used unchanged.
func combinedPEM(secret *corev1.Secret, cfg *piholev1alpha1.PiholeServerTLSConfig) ([]byte, error) {
	certKey := getEnvOrDefault(cfg.CertKey, corev1.TLSCertKey)
	keyKey := getEnvOrDefault(cfg.KeyKey, corev1.TLSPrivateKeyKey)

	cert := secret.Data[certKey]
	if len(cert) == 0 {
		return nil, fmt.Errorf("key %q is missing or empty in serverTLS secret %q", certKey, secret.Name)
	}
	if bytes.Contains(cert, []byte("PRIVATE KEY-----")) {
		return cert, nil
	}
	key := secret.Data[keyKey]
	if len(key) == 0 {
		return nil, fmt.Errorf("key %q is missing or empty in serverTLS secret %q", keyKey, secret.Name)
	}
	return slices.Concat(bytes.TrimSpace(cert), []byte("\n"), bytes.TrimSpace(key), []byte("\n")), nil
}

// reconcileServerTLS keeps the combined PEM Secret in step with the Secret
// referenced by spec.serverTLS and returns a hash of its content, or "" when
// serverTLS is not configured.
func (r *PiholeReconciler) reconcileServerTLS(ctx context.Context, pihole *piholev1alpha1.Pihole) (string, error) {
	if pihole.Spec.ServerTLS == nil {
		return "", nil
	}

	source := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{
		Name:      pihole.Spec.ServerTLS.SecretName,
		Namespace: pihole.Namespace,
	}, source); err != nil {
		return "", fmt.Errorf("failed to get serverTLS secret %q: %w", pihole.Spec.ServerTLS.SecretName, err)
	}
	pem, err := combinedPEM(source, pihole.Spec.ServerTLS)
	if err != nil {
		return "", err
	}

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name:      serverTLSSecretName(pihole),
		Namespace: pihole.Namespace,
	}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		// Never overwrite a Secret that someone else created under this name.
		if secret.ResourceVersion != "" && !metav1.IsControlledBy(secret, pihole) {
			return fmt.Errorf("secret %q already exists and is not managed by this Pihole", secret.Name)
		}
		secret.Labels = map[string]string{
			"app.kubernetes.io/name":       "pihole",
			"app.kubernetes.io/instance":   pihole.Name,
			"app.kubernetes.io/managed-by": "pihole-operator",
		}
		secret.Data = map[string][]byte{serverTLSPEMKey: pem}
		return ctrl.SetControllerReference(pihole, secret, r.Scheme)
	}); err != nil {
		return "", fmt.Errorf("failed to reconcile combined serverTLS secret: %w", err)
	}

	sum := sha256.Sum256(pem)
	return hex.EncodeToString(sum[:]), nil
}

// applyServerTLS makes the pod template serve the combined PEM, or removes every
// trace of it when hash is empty. It reports whether the template changed.
func applyServerTLS(template *corev1.PodTemplateSpec, pihole *piholev1alpha1.Pihole, hash string) bool {
	container := &template.Spec.Containers[0]
	changed := false

	wantSecret, wantCert := "", ""
	if hash != "" {
		wantSecret = serverTLSSecretName(pihole)
		wantCert = serverTLSMountPath + "/" + serverTLSPEMKey
	}

	// Compare only the Secret name: the API server fills in volume defaults.
	haveSecret := ""
	isVolume := func(v corev1.Volume) bool { return v.Name == serverTLSVolume }
	if i := slices.IndexFunc(template.Spec.Volumes, isVolume); i >= 0 && template.Spec.Volumes[i].Secret != nil {
		haveSecret = template.Spec.Volumes[i].Secret.SecretName
	}
	if haveSecret != wantSecret {
		template.Spec.Volumes = slices.DeleteFunc(template.Spec.Volumes, isVolume)
		if wantSecret != "" {
			template.Spec.Volumes = append(template.Spec.Volumes, corev1.Volume{
				Name: serverTLSVolume,
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{SecretName: wantSecret},
				},
			})
		}
		changed = true
	}

	isMount := func(m corev1.VolumeMount) bool { return m.Name == serverTLSVolume }
	if slices.ContainsFunc(container.VolumeMounts, isMount) != (hash != "") {
		container.VolumeMounts = slices.DeleteFunc(container.VolumeMounts, isMount)
		if hash != "" {
			container.VolumeMounts = append(container.VolumeMounts, corev1.VolumeMount{
				Name:      serverTLSVolume,
				MountPath: serverTLSMountPath,
				ReadOnly:  true,
			})
		}
		changed = true
	}

	haveCert, haveLegacyKey := "", false
	for _, e := range container.Env {
		switch e.Name {
		case serverTLSCertEnv:
			haveCert = e.Value
		case serverTLSLegacyKeyEnv:
			haveLegacyKey = true
		}
	}
	if haveCert != wantCert || haveLegacyKey {
		container.Env = slices.DeleteFunc(container.Env, func(e corev1.EnvVar) bool {
			return e.Name == serverTLSCertEnv || e.Name == serverTLSLegacyKeyEnv
		})
		if wantCert != "" {
			container.Env = append(container.Env, corev1.EnvVar{Name: serverTLSCertEnv, Value: wantCert})
		}
		changed = true
	}

	if template.Annotations[serverTLSHashAnnotation] != hash {
		if hash == "" {
			delete(template.Annotations, serverTLSHashAnnotation)
		} else {
			if template.Annotations == nil {
				template.Annotations = map[string]string{}
			}
			template.Annotations[serverTLSHashAnnotation] = hash
		}
		changed = true
	}

	return changed
}

// serverTLSSecretToPiholes maps a Secret to the Piholes serving its certificate,
// so that a renewal is picked up.
func (r *PiholeReconciler) serverTLSSecretToPiholes(ctx context.Context, obj client.Object) []reconcile.Request {
	piholes := &piholev1alpha1.PiholeList{}
	if err := r.List(ctx, piholes, client.InNamespace(obj.GetNamespace())); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "Failed to list Piholes for serverTLS secret", "Secret.Name", obj.GetName())
		return nil
	}
	var requests []reconcile.Request
	for i := range piholes.Items {
		tls := piholes.Items[i].Spec.ServerTLS
		if tls != nil && tls.SecretName == obj.GetName() {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&piholes.Items[i])})
		}
	}
	return requests
}
