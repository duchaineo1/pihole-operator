package controller

import (
	"context"
	"fmt"

	cachev1alpha1 "github.com/duchaineo1/pihole-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// podTarget is a Pi-hole pod that configuration has to be written to.
type podTarget struct {
	Ordinal  int32
	BaseURL  string
	CacheKey string
}

// podTargets returns the pods that configuration must be written to.
//
// Without clustering (always the case for Pi-hole v6) every pod is independent
// and all of them are returned. Once Pi-hole replicates between the pods itself,
// only one is returned.
func podTargets(ctx context.Context, c client.Client, pihole *cachev1alpha1.Pihole, overrides map[string]string) ([]podTarget, error) {
	if isClustered(pihole) {
		ordinal, err := clusterWriterOrdinal(ctx, c, pihole)
		if err != nil {
			return nil, err
		}
		return []podTarget{newPodTarget(pihole, ordinal, overrides)}, nil
	}

	targets := make([]podTarget, 0, desiredSize(pihole))
	for i := range desiredSize(pihole) {
		targets = append(targets, newPodTarget(pihole, i, overrides))
	}
	return targets, nil
}

// countTargetPods returns the number of pods that podTargets selects across all
// given Piholes. It is independent of per-Pihole errors, so a Pihole that fails
// before its pods are visited still counts as missing.
func countTargetPods(piholes []cachev1alpha1.Pihole) int {
	total := 0
	for i := range piholes {
		if isClustered(&piholes[i]) {
			total++
		} else {
			total += int(desiredSize(&piholes[i]))
		}
	}
	return total
}

func desiredSize(pihole *cachev1alpha1.Pihole) int32 {
	if pihole.Spec.Size != nil {
		return *pihole.Spec.Size
	}
	return 1
}

// clusterWriterOrdinal returns the pod that receives all writes to a cluster:
// the one behind the web Service. Pi-hole replicates its lists as a whole and
// the latest edit wins, so edits made on different pods at about the same time
// can undo each other. Sharing the pod with the web UI rules that out.
func clusterWriterOrdinal(ctx context.Context, c client.Client, pihole *cachev1alpha1.Pihole) (int32, error) {
	service := &corev1.Service{}
	name := types.NamespacedName{Name: pihole.Name + "-web", Namespace: pihole.Namespace}
	if err := c.Get(ctx, name, service); err != nil {
		return 0, fmt.Errorf("failed to find the cluster's active pod: %w", err)
	}
	podName := service.Spec.Selector[podNameLabel]
	ordinal, ok := podOrdinal(pihole.Name, podName)
	if !ok {
		return 0, fmt.Errorf("web Service %q does not select a pod of this Pihole: %q", service.Name, podName)
	}
	return int32(ordinal), nil //nolint:gosec // a StatefulSet ordinal always fits in an int32
}

func newPodTarget(pihole *cachev1alpha1.Pihole, ordinal int32, overrides map[string]string) podTarget {
	target := podTarget{
		Ordinal:  ordinal,
		BaseURL:  PodBaseURL(pihole.Name, pihole.Namespace, ordinal),
		CacheKey: PodCacheKey(pihole.Namespace, pihole.Name, ordinal),
	}
	if override, ok := overrides[target.CacheKey]; ok {
		target.BaseURL = override
	} else if override, ok := overrides[fmt.Sprintf("%s/%s", pihole.Namespace, pihole.Name)]; ok {
		target.BaseURL = override
	}
	return target
}
