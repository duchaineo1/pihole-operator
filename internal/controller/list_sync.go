package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// syncRetryInterval is how soon a Blocklist or Whitelist that did not reach
// every pod is retried, for example because a pod was restarting.
const syncRetryInterval = 30 * time.Second

// removalTimeout is how long removing a deleted resource's entries from Pi-hole
// is retried. After that the resource is released anyway, so that a Pi-hole that
// is down for good cannot block the deletion forever.
const removalTimeout = 5 * time.Minute

// retryRemoval reports whether a failed removal should be tried again.
func retryRemoval(deletedAt *metav1.Time, err error) bool {
	return err != nil && deletedAt != nil && time.Since(deletedAt.Time) < removalTimeout
}

// checkRemoved turns the response to a DELETE request into an error unless the
// entry is gone. An entry that did not exist counts as removed.
func checkRemoved(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return newAuthError(resp.StatusCode)
	}
	return fmt.Errorf("delete failed: status=%d", resp.StatusCode)
}

// checkProcessed returns the error that Pi-hole reports in the body of a
// successful response to adding or updating a list or domain. This happens for
// example while gravity swaps the database. An entry that already exists is fine.
func checkProcessed(body []byte) error {
	var resp struct {
		Processed *WhitelistProcessed `json:"processed"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Processed == nil {
		return nil // nothing reported
	}
	for _, e := range resp.Processed.Errors {
		if !strings.Contains(e.Error, "UNIQUE constraint") {
			return fmt.Errorf("pi-hole rejected %s: %s", e.Item, e.Error)
		}
	}
	return nil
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

// gravityTimeout bounds a gravity run. Pi-hole streams its output until it is done,
// which takes minutes for large lists on slow hardware.
const gravityTimeout = 5 * time.Minute

var podListLocks sync.Map // pod cache key -> *sync.Mutex

// lockPodLists serializes changes to a pod's lists and domains across all
// controllers, and returns the function to unlock them. Gravity rebuilds the
// database from a copy, so Pi-hole accepts a change made during a run but loses
// it when the copy is swapped in.
func lockPodLists(cacheKey string) func() {
	lock, _ := podListLocks.LoadOrStore(cacheKey, &sync.Mutex{})
	mu := lock.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// mergeEntries returns synced followed by the desired entries it lacks.
func mergeEntries(synced, desired []string) []string {
	merged := slices.Clone(synced)
	for _, entry := range desired {
		if !slices.Contains(merged, entry) {
			merged = append(merged, entry)
		}
	}
	return merged
}

// withoutEntries returns the entries that are in none of the excluded lists.
func withoutEntries(entries []string, excluded ...[]string) []string {
	var left []string
	for _, entry := range entries {
		if !slices.ContainsFunc(excluded, func(list []string) bool { return slices.Contains(list, entry) }) {
			left = append(left, entry)
		}
	}
	return left
}
