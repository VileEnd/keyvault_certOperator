package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// dropFinalizer takes off the finalizer that versions before 0.2.0 set. It is
// done for every resource, so that none is left waiting for an operator that is
// not running. Only the metadata is written.
func dropFinalizer(ctx context.Context, c client.Client, obj client.Object) error {
	if !controllerutil.ContainsFinalizer(obj, v1alpha1.FinalizerName) {
		return nil
	}
	before, ok := obj.DeepCopyObject().(client.Object)
	if !ok {
		return fmt.Errorf("%T is not a client.Object", obj)
	}
	controllerutil.RemoveFinalizer(obj, v1alpha1.FinalizerName)

	// The patch replaces the whole list, so it must not hit a newer one.
	patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
	if err := c.Patch(ctx, obj, patch); err != nil {
		return fmt.Errorf("removing the finalizer: %w", err)
	}
	return nil
}

// The settings that limit the operator to some namespaces.
const (
	settingWatchNamespaces  = "--watch-namespaces (watchNamespaces in the chart)"
	settingSecretNamespaces = "--secret-namespaces (secretNamespaces in the chart)"
)

// requireNamespace refuses a namespace that a setting leaves out. An empty setting
// leaves none out. Without this check the cache refuses it, with an error that looks
// as if it were worth another try.
func requireNamespace(allowed []string, namespace, setting string) error {
	if len(allowed) == 0 || slices.Contains(allowed, namespace) {
		return nil
	}
	return fmt.Errorf("%w: %q is not one of [%s], set with %s",
		domain.ErrNamespaceNotWatched, namespace, strings.Join(allowed, ", "), setting)
}

// maxEventNote is how many bytes an event's note may have. The API server turns
// a longer one away, and nobody would hear of it.
const maxEventNote = 1024

// emit records an event about obj.
func emit(recorder events.EventRecorder, obj runtime.Object, eventType, reason, action, note string) {
	if recorder == nil {
		return
	}
	recorder.Eventf(obj, nil, eventType, reason, action, "%s", shorten(note, maxEventNote))
}

// shorten cuts text to at most limit bytes, between two characters.
func shorten(text string, limit int) string {
	const more = "..."
	if len(text) <= limit {
		return text
	}
	end := limit - len(more)
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + more
}

// DefaultResyncInterval is used when a resource does not set one. It is
// deliberately on the order of an hour: it exists to catch drift applied to Key
// Vault out of band, while ordinary renewals arrive as Secret watch events
// within seconds.
const DefaultResyncInterval = time.Hour

// minResyncInterval keeps a typo such as "1s" from asking Key Vault all the time.
const minResyncInterval = time.Minute

// resyncInterval is how often to look at Key Vault again. A value that cannot be
// read is no reason to stop syncing: the default applies, and problem says what
// is wrong.
func resyncInterval(policy *v1alpha1.SyncPolicySpec) (interval time.Duration, problem string) {
	if policy == nil || policy.ResyncInterval == "" {
		return DefaultResyncInterval, ""
	}
	interval, err := time.ParseDuration(policy.ResyncInterval)
	if err != nil {
		return DefaultResyncInterval, fmt.Sprintf(
			"syncPolicy.resyncInterval %q cannot be read, so %s applies; write it like 30m or 24h",
			policy.ResyncInterval, DefaultResyncInterval)
	}
	if interval <= 0 {
		return DefaultResyncInterval, ""
	}
	return max(interval, minResyncInterval), ""
}

// generatedSyncPolicy is the policy's setting for a sync resource it generates.
//
// have is what the resource says now. An interval that means the same stays as
// it is written there: versions before 0.2.0 wrote "1h0m0s" for "1h", and an
// upgrade must not rewrite every resource. One that cannot be read is left out,
// so that the API server fills in the default.
func generatedSyncPolicy(want, have *v1alpha1.SyncPolicySpec) *v1alpha1.SyncPolicySpec {
	if want == nil {
		return nil
	}
	out := want.DeepCopy()
	interval, problem := resyncInterval(want)
	if problem != "" {
		out.ResyncInterval = ""
	}
	if have != nil && have.ResyncInterval != "" {
		if current, problem := resyncInterval(have); problem == "" && current == interval {
			out.ResyncInterval = have.ResyncInterval
		}
	}
	return out
}
