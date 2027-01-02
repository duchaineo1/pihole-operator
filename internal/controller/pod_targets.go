package controller

import (
	"fmt"

	cachev1alpha1 "github.com/duchaineo1/pihole-operator/api/v1alpha1"
)

// podTarget is a Pi-hole pod that configuration has to be written to.
type podTarget struct {
	Ordinal  int32
	BaseURL  string
	CacheKey string
}

// podTargets returns the pods that configuration must be written to. Every pod
// is independent, so that is all of them.
func podTargets(pihole *cachev1alpha1.Pihole, overrides map[string]string) []podTarget {
	targets := make([]podTarget, 0, desiredSize(pihole))
	for i := range desiredSize(pihole) {
		targets = append(targets, newPodTarget(pihole, i, overrides))
	}
	return targets
}

// countTargetPods returns the number of pods that podTargets selects across all
// given Piholes. It is independent of per-Pihole errors, so a Pihole that fails
// before its pods are visited still counts as missing.
func countTargetPods(piholes []cachev1alpha1.Pihole) int {
	total := 0
	for i := range piholes {
		total += int(desiredSize(&piholes[i]))
	}
	return total
}

func desiredSize(pihole *cachev1alpha1.Pihole) int32 {
	if pihole.Spec.Size != nil {
		return *pihole.Spec.Size
	}
	return 1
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
