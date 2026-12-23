package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// Condition reasons. Kubernetes requires these to be single CamelCase tokens.
const (
	ReasonSynced             = "Synced"
	ReasonUpToDate           = "UpToDate"
	ReasonImported           = "Imported"
	ReasonSourceInvalid      = "SourceInvalid"
	ReasonSourceNotFound     = "SourceNotFound"
	ReasonCertificateExpired = "CertificateExpired"
	ReasonConfigInvalid      = "ConfigInvalid"
	ReasonVaultError         = "VaultError"
	// ReasonVaultConflict means Key Vault refused the import because the name is
	// soft-deleted, taken by a key or secret, or busy with another operation.
	ReasonVaultConflict   = "VaultConflict"
	ReasonDiscoveryFailed = "DiscoveryFailed"
	// ReasonDiscoveryIncomplete means the discovery pass worked but may have
	// missed hostnames, so nothing was taken away because of it.
	ReasonDiscoveryIncomplete = "DiscoveryIncomplete"
	ReasonIssuanceFailed      = "IssuanceFailed"
	ReasonCertManagerMissing  = "CertManagerMissing"
	ReasonCertManagerFound    = "CertManagerFound"
	// ReasonNotOwned means the Key Vault certificate the resource names belongs
	// to another sync resource, or to nothing this operator created.
	ReasonNotOwned = "VaultCertificateNotOwned"
	// ReasonPruneWithheld means orphaned resources were found but deliberately
	// not deleted, because the discovery pass they were judged against could
	// not be trusted to be complete.
	ReasonPruneWithheld = "PruneWithheld"
	// ReasonPruneFailed means an orphaned resource could not be deleted.
	ReasonPruneFailed = "PruneFailed"
	// ReasonResyncIntervalIgnored means syncPolicy.resyncInterval cannot be read.
	ReasonResyncIntervalIgnored = "ResyncIntervalIgnored"
	// ReasonNotIssued and ReasonNotSynced say how far the first certificate has come
	// that keeps CertificatesReady from being True.
	ReasonNotIssued = "NotIssued"
	ReasonNotSynced = "NotSynced"
	// ReasonTargetChanged means the certificate moved to another place in Key
	// Vault, which a listener does not follow on its own.
	ReasonTargetChanged = "TargetChanged"
)

// statusTimeout is how long a pass that ran out of time may take to report it.
const statusTimeout = 10 * time.Second

// stopped reports whether the operator is being shut down, as opposed to a pass that
// ran out of time. Every replaced pod ends that way, so the errors of such a pass
// say nothing about its resource.
func stopped(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled)
}

// updateStatus writes a resource's status subresource.
//
// A NotFound is tolerated: the resource was deleted while this pass was running
// and there is nothing left to report on. A conflict is returned, so the pass is
// retried against the current object. It used to be swallowed on the grounds
// that whatever caused it would wake the controller anyway, but a label or
// annotation edit conflicts without changing the generation, and the watch
// predicate rightly ignores those -- the status would then stay stale until the
// next resync.
//
// A pass that ran out of time still gets to report that.
func updateStatus(ctx context.Context, c client.Client, obj client.Object) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		extended, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusTimeout)
		defer cancel()
		ctx = extended
	}
	if err := c.Status().Update(ctx, obj); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("updating status: %w", err)
	}
	return nil
}

// maxConditionMessage is the most that the API server takes. It refuses a status with a
// longer message as a whole.
const maxConditionMessage = 32768

func setCondition(conditions *[]metav1.Condition, conditionType, reason, message string,
	status metav1.ConditionStatus, generation int64,
) {
	// SetStatusCondition only moves LastTransitionTime when the status actually
	// changes, so calling this every reconcile stays idempotent.
	meta.SetStatusCondition(conditions, metav1.Condition{
		Type:               conditionType,
		Status:             status,
		Reason:             reason,
		Message:            shorten(message, maxConditionMessage),
		ObservedGeneration: generation,
	})
}

func setTrue(conditions *[]metav1.Condition, conditionType, reason, message string, generation int64) {
	setCondition(conditions, conditionType, reason, message, metav1.ConditionTrue, generation)
}

func setFalse(conditions *[]metav1.Condition, conditionType, reason, message string, generation int64) {
	setCondition(conditions, conditionType, reason, message, metav1.ConditionFalse, generation)
}

// withWarnings writes the message of a condition: text, if any, and then every
// warning behind its reason.
func withWarnings(warnings []domain.Warning, text ...string) string {
	for _, warning := range warnings {
		text = append(text, warning.Reason+": "+warning.Message)
	}
	return strings.Join(text, "; ")
}

// classify decides whether an error can be fixed by retrying.
//
// Domain errors describe the data, not a transient failure: an expired
// certificate or a key that does not match its certificate will not repair
// itself on the next attempt. Retrying those with exponential backoff would
// spin the queue and bury the real signal, so they are reported as a condition
// and re-checked on the ordinary resync instead. Everything else -- Key Vault
// throttling, API server hiccups, network failures -- is worth a backoff, and
// is reported as fallback, which says what was being done.
func classify(err error, fallback string) (reason string, retryable bool) {
	switch {
	case apierrors.IsNotFound(err):
		// Normal while cert-manager is still issuing: the sync resource is
		// created alongside the Certificate, so it necessarily runs before the
		// Secret exists. The Secret watch wakes this controller the moment it
		// appears, so there is nothing to back off for.
		return ReasonSourceNotFound, false
	case errors.Is(err, domain.ErrExpired), errors.Is(err, domain.ErrNotYetValid):
		return ReasonCertificateExpired, false
	case errors.Is(err, domain.ErrInvalidSource):
		return ReasonSourceInvalid, false
	case errors.Is(err, domain.ErrInvalidVaultName),
		errors.Is(err, domain.ErrInvalidPKCS12Profile),
		errors.Is(err, domain.ErrInvalidZone),
		errors.Is(err, domain.ErrInvalidHost),
		// Terminal on purpose: no amount of retrying makes a vault permitted,
		// and the 403 it would otherwise produce looks retryable.
		errors.Is(err, domain.ErrVaultNotAllowed),
		errors.Is(err, domain.ErrNamespaceNotWatched):
		return ReasonConfigInvalid, false
	case errors.Is(err, domain.ErrVaultCertificateNotOwned):
		return ReasonNotOwned, false
	case errors.Is(err, domain.ErrVaultConflict):
		// Somebody has to act in Azure. This operator never recovers anything, and
		// its default role would not let it. Backing off against it would only
		// bury the instruction under retries.
		return ReasonVaultConflict, false
	default:
		return fallback, true
	}
}
