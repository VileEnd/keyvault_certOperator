package controller

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/validate/content"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/azure"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/pkcs12"
)

// SecretRefIndexKey indexes sync resources by the Secret they reference, so a
// Secret event can be mapped back to the resources that care about it.
const SecretRefIndexKey = ".spec.source.secretRef.name"

// SyncConcurrency is how many certificates are synced at once. With a single
// worker, one certificate backing off against a slow or throttled vault holds
// up every other one behind it.
const SyncConcurrency = 4

// ReconcileTimeout bounds one reconcile. The Azure SDK sets no overall deadline
// of its own, so without this a connection that hangs after the handshake would
// hold its worker indefinitely.
const ReconcileTimeout = 2 * time.Minute

// KeyVaultCertificateSyncReconciler keeps one TLS Secret mirrored into one Key
// Vault certificate.
type KeyVaultCertificateSyncReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder

	Source app.CertificateSource
	Vault  app.VaultRepository
	Clock  app.Clock

	// Cloud is the Azure cloud the operator's identity lives in. It resolves a
	// bare vault name on any resource that does not name a cloud of its own.
	Cloud azure.Cloud

	// AllowedVaults bounds which Key Vaults this operator may write to. Empty
	// permits every vault, which is the behaviour that existed before the flag
	// and stays the default so an upgrade changes nothing on its own.
	AllowedVaults domain.VaultAllowlist

	// Ownership decides which existing Key Vault certificates a sync may import
	// over. The zero value is the default, domain.OwnershipAdoptUntagged.
	Ownership domain.OwnershipMode

	// SecretNamespaces are the namespaces the operator may read Secrets in. Empty
	// means every namespace it sees.
	SecretNamespaces []string
}

// +kubebuilder:rbac:groups=certsync.vileend.io,resources=keyvaultcertificatesyncs,verbs=list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=certsync.vileend.io,resources=keyvaultcertificatesyncs/status,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=list;watch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile brings one certificate into Key Vault.
func (r *KeyVaultCertificateSyncReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var sync v1alpha1.KeyVaultCertificateSync
	if err := r.Get(ctx, req.NamespacedName, &sync); err != nil {
		if apierrors.IsNotFound(err) {
			// The Key Vault certificate is deliberately left in place. Application
			// Gateway may still be serving it, and deleting or disabling the version
			// a listener holds takes that listener down. Cleaning up the vault is an
			// operator decision, not something a "kubectl delete" should trigger.
			forgetSync(req.NamespacedName)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if err := dropFinalizer(ctx, r.Client, &sync); err != nil {
		return ctrl.Result{}, err
	}
	if !sync.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	exportSync(&sync)

	resync, problem := resyncInterval(sync.Spec.SyncPolicy)
	if problem != "" {
		emit(r.Recorder, &sync, corev1.EventTypeWarning, ReasonResyncIntervalIgnored, "Sync", problem)
	}

	outcome, err := r.sync(ctx, &sync)
	if err != nil {
		if stopped(ctx) {
			return ctrl.Result{}, err
		}
		reason, retryable := classify(err, ReasonVaultError)
		if reason == ReasonSourceNotFound {
			// Worth a line when it starts, but not again with every pass.
			level := 0
			if before := meta.FindStatusCondition(sync.Status.Conditions, v1alpha1.ConditionReady); before != nil && before.Reason == reason {
				level = 1
			}
			log.V(level).Info("waiting for the source certificate", "reason", err.Error())
		} else {
			log.Error(err, "sync failed", "reason", reason, "retryable", retryable)
			syncTotal.WithLabelValues(sync.Namespace, sync.Name, "error").Inc()
		}

		sync.Status.ObservedGeneration = sync.Generation
		setFalse(&sync.Status.Conditions, v1alpha1.ConditionSynced, reason, err.Error(), sync.Generation)
		setFalse(&sync.Status.Conditions, v1alpha1.ConditionReady, reason, err.Error(), sync.Generation)
		emit(r.Recorder, &sync, corev1.EventTypeWarning, reason, "Sync", err.Error())

		if statusErr := r.updateStatus(ctx, &sync); statusErr != nil {
			return ctrl.Result{}, statusErr
		}
		if retryable {
			return ctrl.Result{}, err
		}
		// Not retryable by backoff, but still worth re-checking: the fix usually
		// arrives as a renewed Secret, which also wakes this controller directly.
		return ctrl.Result{RequeueAfter: jitter(resync)}, nil
	}

	r.applyOutcome(&sync, outcome)
	if err := r.updateStatus(ctx, &sync); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{RequeueAfter: jitter(resync)}, nil
}

func (r *KeyVaultCertificateSyncReconciler) sync(
	ctx context.Context, sync *v1alpha1.KeyVaultCertificateSync,
) (app.SyncOutcome, error) {
	if err := requireNamespace(r.SecretNamespaces, sync.Namespace, settingSecretNamespaces); err != nil {
		return app.SyncOutcome{}, err
	}
	// The API server refuses such a name only in a new resource. Later errors repeat the
	// name, and some of them show a command to run.
	secretName := sync.Spec.Source.SecretRef.Name
	if len(content.IsDNS1123Subdomain(secretName)) > 0 {
		return app.SyncOutcome{}, fmt.Errorf("%w: no Secret can have the name in spec.source.secretRef", domain.ErrInvalidSource)
	}

	vaultURL, err := azure.ResourceVaultURL(vaultTarget(sync.Spec.KeyVault), vaultCloud(sync.Spec.KeyVault, r.Cloud))
	if err != nil {
		return app.SyncOutcome{}, fmt.Errorf("%w: %w", domain.ErrInvalidVaultName, err)
	}
	if !r.AllowedVaults.Permits(vaultURL) {
		return app.SyncOutcome{}, fmt.Errorf("%w: %q is not one of [%s]",
			domain.ErrVaultNotAllowed, vaultURL, r.AllowedVaults)
	}

	encoder, err := pkcs12.NewEncoder(pkcs12Profile(sync.Spec.SyncPolicy))
	if err != nil {
		return app.SyncOutcome{}, fmt.Errorf("%w: %w", domain.ErrInvalidPKCS12Profile, err)
	}

	syncer := &app.Syncer{Source: r.Source, Vault: r.Vault, Encode: encoder, Clock: r.Clock, Ownership: r.Ownership}
	return syncer.Sync(ctx, app.SyncRequest{
		// Cross-namespace references are not offered, so the Secret is always in
		// the resource's own namespace.
		Source: app.SecretRef{Namespace: sync.Namespace, Name: secretName},
		Vault: app.VaultRef{
			VaultURL:        vaultURL,
			CertificateName: sync.Spec.KeyVault.CertificateName,
		},
		CurrentName:    sync.Status.CertificateName,
		LastThumbprint: sync.Status.LastSyncedThumbprint,
		LastIdentifier: sync.Status.SecretIdentifier,
	})
}

func (r *KeyVaultCertificateSyncReconciler) applyOutcome(
	sync *v1alpha1.KeyVaultCertificateSync, outcome app.SyncOutcome,
) {
	now := metav1.NewTime(r.Clock.Now())
	notAfter := metav1.NewTime(outcome.NotAfter)

	// Captured before status is overwritten: the gauge is labelled by
	// certificate name, so a rename would otherwise leave the old series
	// exported forever, reporting an expiry nothing is refreshing any more.
	previousName := sync.Status.CertificateName

	// The listener is configured by hand, so somebody has to hear of this.
	if previous := sync.Status.SecretIdentifier; previous != "" && previous != outcome.SecretIdentifier {
		emit(r.Recorder, sync, corev1.EventTypeWarning, ReasonTargetChanged, "Sync", fmt.Sprintf(
			"now synced to %s; a listener that still uses %s keeps the certificate it has, which is no longer renewed there",
			outcome.SecretIdentifier, previous))
	}

	sync.Status.ObservedGeneration = sync.Generation
	sync.Status.CertificateName = outcome.CertificateName
	sync.Status.SecretIdentifier = outcome.SecretIdentifier
	sync.Status.LastSyncedThumbprint = outcome.Thumbprint
	sync.Status.ChainDigest = outcome.ChainDigest
	sync.Status.DNSNames = truncate(outcome.DNSNames, maxReportedDNSNames)
	sync.Status.NotAfter = &notAfter
	sync.Status.LastSyncTime = &now
	if outcome.Version != "" {
		sync.Status.VaultCertificateVersion = outcome.Version
	}

	reason, message := ReasonUpToDate, "certificate in Key Vault already matches the cluster"
	if outcome.Action == domain.ActionImport {
		reason = ReasonImported
		message = fmt.Sprintf("imported into Key Vault (%s)", outcome.Reason)
		emit(r.Recorder, sync, corev1.EventTypeNormal, ReasonImported, "Import", message)
	}
	for _, warning := range outcome.Warnings {
		emit(r.Recorder, sync, corev1.EventTypeWarning, warning.Reason, "Sync", warning.Message)
	}

	setTrue(&sync.Status.Conditions, v1alpha1.ConditionSynced, reason, message, sync.Generation)
	if slices.ContainsFunc(outcome.Warnings, func(w domain.Warning) bool { return w.Reason == domain.ReasonDisabledInVault }) {
		// Synced is true -- the vault holds the right bytes -- but Ready is not,
		// because the certificate is not actually being served. Reporting Ready
		// here is what would let a listener stay down with nothing to look at.
		setFalse(&sync.Status.Conditions, v1alpha1.ConditionReady,
			domain.ReasonDisabledInVault, withWarnings(outcome.Warnings), sync.Generation)
	} else {
		setTrue(&sync.Status.Conditions, v1alpha1.ConditionReady, ReasonSynced,
			withWarnings(outcome.Warnings, "certificate is available at "+outcome.SecretIdentifier), sync.Generation)
	}

	syncTotal.WithLabelValues(sync.Namespace, sync.Name, string(outcome.Action)).Inc()
	if previousName != "" && previousName != outcome.CertificateName {
		certificateNotAfter.DeleteLabelValues(sync.Namespace, sync.Name, previousName)
	}
}

func (r *KeyVaultCertificateSyncReconciler) updateStatus(
	ctx context.Context, sync *v1alpha1.KeyVaultCertificateSync,
) error {
	exportSync(sync)
	return updateStatus(ctx, r.Client, sync)
}

// SetupWithManager registers the controller and the index that makes Secret
// events routable.
func (r *KeyVaultCertificateSyncReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(), &v1alpha1.KeyVaultCertificateSync{}, SecretRefIndexKey,
		func(obj client.Object) []string {
			sync, ok := obj.(*v1alpha1.KeyVaultCertificateSync)
			if !ok || sync.Spec.Source.SecretRef.Name == "" {
				return nil
			}
			return []string{sync.Spec.Source.SecretRef.Name}
		},
	); err != nil {
		return fmt.Errorf("indexing %s: %w", SecretRefIndexKey, err)
	}

	managed, err := predicate.LabelSelectorPredicate(metav1.LabelSelector{
		MatchLabels: map[string]string{v1alpha1.LabelManaged: v1alpha1.LabelManagedValue},
	})
	if err != nil {
		return fmt.Errorf("building the managed-secret predicate: %w", err)
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.KeyVaultCertificateSync{}, builder.WithPredicates(specOrDeletionChanged())).
		Named("keyvaultcertificatesync").
		WithOptions(controller.Options{
			MaxConcurrentReconciles: SyncConcurrency,
			ReconciliationTimeout:   ReconcileTimeout,
		}).
		Watches(
			&corev1.Secret{},
			handler.EnqueueRequestsFromMapFunc(r.syncsForSecret),
			// Secrets carry no generation, so a data change is only visible as a
			// resourceVersion change. The real comparison happens against Key
			// Vault's thumbprint, which is why a spurious wake is harmless.
			builder.WithPredicates(predicate.And(managed, predicate.ResourceVersionChangedPredicate{})),
		).
		Complete(r)
}

// specOrDeletionChanged lets through only the updates a reconcile can act on: a
// spec change, or the start of a deletion.
//
// Without it the controllers wake themselves. Every successful pass stamps a
// fresh timestamp into status, that write arrives back as an update event, and
// the pass it triggers reads Key Vault again and stamps another. It stops only
// when two passes land inside the same second, so a vault slow enough to take
// longer than that turns it into a loop. Periodic drift detection is unaffected:
// that is RequeueAfter, not an event.
func specOrDeletionChanged() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectOld == nil || e.ObjectNew == nil {
				return false
			}
			return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() ||
				e.ObjectOld.GetDeletionTimestamp().IsZero() != e.ObjectNew.GetDeletionTimestamp().IsZero()
		},
	}
}

// readyChanged lets an update through with which a sync resource starts or stops
// being Ready for what it asks for now.
func readyChanged() predicate.Predicate {
	ready := func(obj client.Object) bool {
		sync, ok := obj.(*v1alpha1.KeyVaultCertificateSync)
		if !ok {
			return false
		}
		why, _ := unready(sync, meta.FindStatusCondition(sync.Status.Conditions, v1alpha1.ConditionReady))
		return why == ""
	}
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool { return ready(e.ObjectOld) != ready(e.ObjectNew) },
	}
}

// syncsForSecret maps a Secret event to the resources referencing it, so a
// renewal propagates within seconds instead of waiting for the resync.
func (r *KeyVaultCertificateSyncReconciler) syncsForSecret(ctx context.Context, obj client.Object) []reconcile.Request {
	var list v1alpha1.KeyVaultCertificateSyncList
	if err := r.List(ctx, &list,
		client.InNamespace(obj.GetNamespace()),
		client.MatchingFields{SecretRefIndexKey: obj.GetName()},
	); err != nil {
		logf.FromContext(ctx).Error(err, "mapping secret to sync resources",
			"secret", client.ObjectKeyFromObject(obj))
		return nil
	}

	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		requests = append(requests, reconcile.Request{
			NamespacedName: client.ObjectKeyFromObject(&list.Items[i]),
		})
	}
	return requests
}

// ManagedSecretSelector is the label selector the manager's cache uses to limit
// which Secrets are ever read into memory.
func ManagedSecretSelector() labels.Selector {
	return labels.SelectorFromSet(labels.Set{v1alpha1.LabelManaged: v1alpha1.LabelManagedValue})
}

func vaultTarget(spec v1alpha1.KeyVaultSpec) string {
	if spec.VaultURL != "" {
		return spec.VaultURL
	}
	return spec.Name
}

// vaultCloud picks the cloud a bare vault name resolves against: the one the
// resource names, or the operator's own when it names none.
func vaultCloud(spec v1alpha1.KeyVaultSpec, fallback azure.Cloud) azure.Cloud {
	if spec.Cloud != "" {
		return azure.Cloud(spec.Cloud)
	}
	return fallback
}

func pkcs12Profile(policy *v1alpha1.SyncPolicySpec) pkcs12.Profile {
	if policy == nil {
		return pkcs12.ProfileLegacy
	}
	return pkcs12.Profile(policy.PKCS12Profile)
}

// jitter spreads requeues so that many resources do not all wake together and
// hit Key Vault's import throttle in one burst.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultResyncInterval
	}
	spread := d / 10
	if spread <= 0 {
		return d
	}
	return d + time.Duration(rand.Int64N(int64(spread)))
}
