package controller

import (
	"fmt"
	"time"

	cachev1alpha1 "github.com/duchaineo1/pihole-operator/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// syncRetryInterval is how soon a Blocklist or Whitelist that did not reach
// every pod is retried, for example because a pod was restarting.
const syncRetryInterval = 30 * time.Second

// countTargetPods returns the number of pods across all given Piholes. It is
// independent of per-Pihole errors, so a Pihole that fails before its pods are
// visited still counts as missing.
func countTargetPods(piholes []cachev1alpha1.Pihole) int {
	total := 0
	for i := range piholes {
		if size := piholes[i].Spec.Size; size != nil {
			total += int(*size)
		} else {
			total++
		}
	}
	return total
}

// syncOutcome returns the Available condition and requeue delay for a sync that
// reached succeeded out of total pods. resync applies once every pod is in sync.
func syncOutcome(conditionType string, succeeded, total int, lastErr error, resync time.Duration) (metav1.Condition, time.Duration) {
	condition := metav1.Condition{Type: conditionType, Status: metav1.ConditionFalse}
	switch {
	case lastErr == nil:
		condition.Status = metav1.ConditionTrue
		condition.Reason = "Applied"
		condition.Message = fmt.Sprintf("Applied to %d/%d Pihole pod(s)", succeeded, total)
		return condition, resync
	case succeeded == 0:
		condition.Reason = "ApplyFailed"
		condition.Message = fmt.Sprintf("Failed to apply: %s", lastErr)
	default:
		condition.Reason = "PartiallyApplied"
		condition.Message = fmt.Sprintf("Applied to %d/%d Pihole pod(s); retrying: %s", succeeded, total, lastErr)
	}
	return condition, min(syncRetryInterval, resync)
}

// ignoreStatusUpdates drops events caused by the controller's own status
// writes. Without it, an error message or sync time that differs on every pass
// re-triggers the reconcile immediately and bypasses the requeue delay.
// Annotation changes still pass, so a sync can be forced by hand.
func ignoreStatusUpdates() predicate.Predicate {
	return predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{})
}
