package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/azure"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
)

// maxReportedSkippedHosts bounds the skipped-host sample kept in status. A large
// cluster can route thousands of hostnames, and an unbounded status field would
// put all of them into etcd on every reconcile. The full count is reported
// alongside the sample.
const maxReportedSkippedHosts = 50

// These mirror the MaxItems on the status fields they bound. The API server
// rejects a status that exceeds them, and a rejected status update is not a
// cosmetic failure: the policy would report nothing at all, on every pass,
// forever. Verified against a real API server -- 101 listeners and 101 SANs are
// both refused.
const (
	maxReportedCertificates = 100
	maxReportedListeners    = 100
	maxReportedDNSNames     = 100
)

// maxReportedErrors bounds how many failures one message lists. A missing
// permission fails for every certificate in the same way.
const maxReportedErrors = 5

// DefaultDiscoveryInterval is how often discovery re-runs without an event.
const DefaultDiscoveryInterval = 10 * time.Minute

// PendingInterval replaces it while a certificate is not ready, or a hostname waits for one that
// is being issued. No event says that cert-manager has finished one.
const PendingInterval = time.Minute

// WildcardCertificatePolicyReconciler discovers the hostnames the cluster
// routes, has cert-manager issue the wildcards that cover them, and generates
// the sync resources that push those into Key Vault.
type WildcardCertificatePolicyReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder

	Certificates *kube.CertificateWriter
	Clock        app.Clock

	// HTTPRoutesAvailable records whether the Gateway API CRDs were present at
	// startup. The watch cannot be established for an unknown type, so enabling
	// Gateway API afterwards needs an operator restart, which the manager does
	// for itself once it sees the kinds being served.
	HTTPRoutesAvailable bool
	// GatewaysAvailable records the same for the Gateway kind.
	GatewaysAvailable bool

	// Cloud is the Azure cloud the operator's identity lives in. It resolves a
	// bare vault name on any resource that does not name a cloud of its own.
	Cloud azure.Cloud

	// AllowedVaults bounds which Key Vaults this operator may write to. Empty
	// permits every vault, which is the behaviour that existed before the flag
	// and stays the default so an upgrade changes nothing on its own.
	AllowedVaults domain.VaultAllowlist

	// WatchNamespaces are the namespaces the operator sees. Empty means all.
	WatchNamespaces []string
	// SecretNamespaces are those it may read Secrets in. Empty means all of the above.
	SecretNamespaces []string
}

// +kubebuilder:rbac:groups=certsync.vileend.io,resources=wildcardcertificatepolicies,verbs=list;watch;update;patch
// +kubebuilder:rbac:groups=certsync.vileend.io,resources=wildcardcertificatepolicies/status,verbs=update
// +kubebuilder:rbac:groups=certsync.vileend.io,resources=wildcardcertificatepolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=httproutes,verbs=list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways,verbs=list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=list;watch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=list;watch;create;update;delete

// Reconcile runs one discovery and issuance pass.
func (r *WildcardCertificatePolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var policy v1alpha1.WildcardCertificatePolicy
	if err := r.Get(ctx, req.NamespacedName, &policy); err != nil {
		if apierrors.IsNotFound(err) {
			forgetPolicy(req.Name)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if err := dropFinalizer(ctx, r.Client, &policy); err != nil {
		return ctrl.Result{}, err
	}
	if !policy.DeletionTimestamp.IsZero() {
		// Generated Certificates and sync resources are owner-referenced, so the
		// garbage collector removes them. Key Vault is never touched.
		return ctrl.Result{}, nil
	}
	exportReadiness(kindPolicy, &policy, policy.Status.Conditions)

	state, err := r.plan(ctx, &policy)
	if err != nil {
		reason, retry := classify(err, ReasonDiscoveryFailed)
		setFalse(&policy.Status.Conditions, v1alpha1.ConditionDiscovered, ReasonDiscoveryFailed, err.Error(), policy.Generation)
		return r.fail(ctx, &policy, reason, "Discover", retry, err)
	}

	doubt := r.discoveryDoubt(&policy, state)
	r.recordPlan(&policy, state, doubt)

	available, err := r.Certificates.Available(ctx)
	if err != nil {
		return r.fail(ctx, &policy, ReasonIssuanceFailed, "Issue", true, err)
	}
	if !available {
		// Degrade loudly rather than fail: the required certificates are still
		// reported, so the plan is visible even before cert-manager is installed.
		const msg = "the cert-manager Certificate CRD is not installed, so no certificates can be issued; " +
			"status.requiredCertificates still reports what this policy would create"
		setFalse(&policy.Status.Conditions, v1alpha1.ConditionCertManagerAvailable, ReasonCertManagerMissing, msg, policy.Generation)
		setFalse(&policy.Status.Conditions, v1alpha1.ConditionCertificatesReady, ReasonCertManagerMissing, msg, policy.Generation)
		return r.fail(ctx, &policy, ReasonCertManagerMissing, "Issue", false, errors.New(msg))
	}
	setTrue(&policy.Status.Conditions, v1alpha1.ConditionCertManagerAvailable, ReasonCertManagerFound,
		"cert-manager is installed", policy.Generation)

	if _, problem := resyncInterval(policy.Spec.SyncPolicy); problem != "" {
		emit(r.Recorder, &policy, corev1.EventTypeWarning, ReasonResyncIntervalIgnored, "Issue", problem)
	}

	// Pruning goes on whatever happened to the other certificates. Which ones it
	// may take was decided before any of them changed.
	certs, applyErrs := r.apply(ctx, &policy, state)
	outcome, kept, pruneErrs := r.handleOrphans(ctx, &policy, state, doubt)
	message := found(state) + outcome
	r.recordCertificates(&policy, append(certs, r.orphaned(ctx, &policy, kept)...))

	if errs := slices.Concat(applyErrs, pruneErrs); len(errs) > 0 {
		reason, action := ReasonIssuanceFailed, "Issue"
		if len(applyErrs) == 0 {
			reason, action = ReasonPruneFailed, "Prune"
		}
		// Somebody else's object stays theirs however often this is tried.
		retry := slices.ContainsFunc(errs, func(err error) bool { return !errors.Is(err, domain.ErrForeignObject) })
		return r.fail(ctx, &policy, reason, action, retry, errs...)
	}

	// Withholding a prune leaves the cluster in a correct but unintended state,
	// so it is surfaced rather than logged: the resources are still there and
	// the operator is not going to remove them until the cause is addressed.
	if orphans := len(state.Orphans); orphans > 0 && doubt != "" && policy.Spec.OrphanPolicy == v1alpha1.OrphanPrune {
		return r.fail(ctx, &policy, ReasonPruneWithheld, "Prune", false, fmt.Errorf(
			"%s; %d orphaned resource(s) were kept rather than deleted because %s", message, orphans, doubt))
	}

	setTrue(&policy.Status.Conditions, v1alpha1.ConditionReady, ReasonSynced, message, policy.Generation)
	if err := r.updateStatus(ctx, &policy); err != nil {
		return ctrl.Result{}, err
	}
	// While a certificate is renewed, it stays Ready. A hostname that waits for that wants to
	// know when it is over.
	if state.SkipCounts[domain.ReasonOrdering] == 0 && meta.IsStatusConditionTrue(policy.Status.Conditions, v1alpha1.ConditionCertificatesReady) {
		return ctrl.Result{RequeueAfter: jitter(DefaultDiscoveryInterval)}, nil
	}
	return ctrl.Result{RequeueAfter: jitter(PendingInterval)}, nil
}

// fail reports why the policy is not Ready, and says when to try again: with
// backoff, or at the regular pass if another try is no use.
//
// A conflict is no reason. Somebody changed the object at the same moment, and the
// next pass starts from what it is now.
func (r *WildcardCertificatePolicyReconciler) fail(
	ctx context.Context, policy *v1alpha1.WildcardCertificatePolicy, reason, action string, retry bool, errs ...error,
) (ctrl.Result, error) {
	reasons := slices.DeleteFunc(slices.Clone(errs), apierrors.IsConflict)
	if len(reasons) == 0 || stopped(ctx) {
		return ctrl.Result{}, errors.Join(errs...)
	}

	failure := reasons[0]
	if len(reasons) > 1 {
		failure = errors.New(listErrors(reasons))
	}
	policy.Status.ObservedGeneration = policy.Generation
	setFalse(&policy.Status.Conditions, v1alpha1.ConditionReady, reason, failure.Error(), policy.Generation)
	emit(r.Recorder, policy, corev1.EventTypeWarning, reason, action, failure.Error())
	if err := r.updateStatus(ctx, policy); err != nil {
		return ctrl.Result{}, err
	}
	if retry {
		return ctrl.Result{}, failure
	}
	logf.FromContext(ctx).Error(failure, "the policy is not ready", "reason", reason)
	return ctrl.Result{RequeueAfter: jitter(DefaultDiscoveryInterval)}, nil
}

func (r *WildcardCertificatePolicyReconciler) plan(
	ctx context.Context, policy *v1alpha1.WildcardCertificatePolicy,
) (app.DesiredState, error) {
	vaultURL, err := azure.ResourceVaultURL(vaultTarget(policy.Spec.KeyVault), vaultCloud(policy.Spec.KeyVault, r.Cloud))
	if err != nil {
		return app.DesiredState{}, fmt.Errorf("%w: %w", domain.ErrInvalidVaultName, err)
	}
	// Checked here as well as in the sync controller. Without it a policy would
	// happily issue certificates and generate sync resources that can only ever
	// fail, spending Let's Encrypt rate limit on a vault it may not write to.
	if !r.AllowedVaults.Permits(vaultURL) {
		return app.DesiredState{}, fmt.Errorf("%w: %q is not one of [%s]",
			domain.ErrVaultNotAllowed, vaultURL, r.AllowedVaults)
	}

	// The same goes for a namespace the operator may not look at.
	if err := cmp.Or(
		requireNamespace(r.WatchNamespaces, policy.Spec.CertificateNamespace, settingWatchNamespaces),
		requireNamespace(r.SecretNamespaces, policy.Spec.CertificateNamespace, settingSecretNamespaces),
	); err != nil {
		return app.DesiredState{}, err
	}

	discovery := policy.Spec.Discovery
	selector, err := kube.SelectorFrom(namespaceSelector(discovery))
	if err != nil {
		return app.DesiredState{}, fmt.Errorf("%w: %w", domain.ErrInvalidZone, err)
	}

	hosts := &kube.HostSource{
		Reader:            r.Client,
		IncludeIngress:    enabled(discovery, func(d *v1alpha1.DiscoverySpec) *bool { return d.Ingress }),
		IncludeHTTPRoutes: r.HTTPRoutesAvailable && enabled(discovery, func(d *v1alpha1.DiscoverySpec) *bool { return d.HTTPRoutes }),
		IncludeGateways:   r.GatewaysAvailable && enabled(discovery, func(d *v1alpha1.DiscoverySpec) *bool { return d.Gateways }),
		NamespaceSelector: selector,
	}

	var required []string
	for _, cert := range policy.Status.RequiredCertificates {
		required = append(required, cert.Name)
	}
	return app.NewPlanner(hosts, r.Certificates, r.Clock).Plan(ctx, app.PolicySpec{
		Name:                 policy.Name,
		CertificateNamespace: policy.Spec.CertificateNamespace,
		Zones:                policy.Spec.Zones,
		MaxCertificates:      int(policy.Spec.MaxCertificates),
		Required:             required,
		SourceMissing:        r.missingSource(policy) != "",
		Grouping:             domain.Grouping(policy.Spec.Grouping),
		IssueZoneWildcards:   policy.Spec.IssueZoneWildcards,
		VaultURL:             vaultURL,
	})
}

// apply creates the cert-manager Certificate and the sync resource for each
// planned certificate. One that fails does not keep the others from their turn.
func (r *WildcardCertificatePolicyReconciler) apply(
	ctx context.Context, policy *v1alpha1.WildcardCertificatePolicy, state app.DesiredState,
) (certs []generated, errs []error) {
	for _, cert := range state.Certificates {
		made := generated{name: cert.Name}
		made.certificate, made.err = r.Certificates.Ensure(ctx, policy, kube.CertificateRequest{
			Name:       cert.Name,
			Namespace:  policy.Spec.CertificateNamespace,
			Covers:     cert.Covers,
			SecretName: cert.SecretName,
			DNSNames:   cert.AllNames(),
			Now:        r.Clock.Now(),
			IssuerRef: cmmeta.IssuerReference{
				Name:  policy.Spec.IssuerRef.Name,
				Kind:  policy.Spec.IssuerRef.Kind,
				Group: policy.Spec.IssuerRef.Group,
			},
		})
		if made.err == nil {
			made.sync, made.err = r.ensureSync(ctx, policy, cert)
		}
		if made.err != nil {
			errs = append(errs, made.err)
		}
		certs = append(certs, made)
	}
	return certs, errs
}

func (r *WildcardCertificatePolicyReconciler) ensureSync(
	ctx context.Context, policy *v1alpha1.WildcardCertificatePolicy, cert app.DesiredCertificate,
) (*v1alpha1.KeyVaultCertificateSync, error) {
	sync := &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Name: cert.Name, Namespace: policy.Spec.CertificateNamespace},
	}

	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, sync, func() error {
		if err := kube.Claim(policy, sync, cert.Name, cert.Covers, r.Scheme); err != nil {
			return err
		}
		sync.Spec.Source.SecretRef.Name = cert.SecretName
		sync.Spec.KeyVault = policy.Spec.KeyVault
		sync.Spec.KeyVault.CertificateName = cert.Name
		sync.Spec.SyncPolicy = generatedSyncPolicy(policy.Spec.SyncPolicy, sync.Spec.SyncPolicy)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ensuring sync resource %s/%s: %w", policy.Spec.CertificateNamespace, cert.Name, err)
	}
	return sync, nil
}

// handleOrphans deals with resources this policy generated that the current
// plan no longer requires. It returns those that stay, and says in words what
// became of all of them.
//
// Retain is the default and deliberately so. An Application Gateway listener may
// still be serving a certificate whose last Ingress just disappeared. Pruning
// ends its renewal and its sync, so that listener would one day serve an expired
// one. Under either policy the Key Vault certificate itself is left alone.
//
// Pruning is judged entirely against the current discovery pass, so it is only
// safe when that pass can be trusted. A failed pass never reaches here.
func (r *WildcardCertificatePolicyReconciler) handleOrphans(
	ctx context.Context, policy *v1alpha1.WildcardCertificatePolicy, state app.DesiredState, doubt string,
) (outcome string, kept []domain.Orphan, errs []error) {
	prune := policy.Spec.OrphanPolicy == v1alpha1.OrphanPrune
	switch {
	case len(state.Orphans) == 0:
		return "", nil, nil
	case !prune:
		return fmt.Sprintf("; %d no longer required and retained (the Key Vault certificate is never deleted)",
			len(state.Orphans)), state.Orphans, nil
	case doubt != "":
		return fmt.Sprintf("; %d no longer required and retained despite orphanPolicy: Prune", len(state.Orphans)),
			state.Orphans, nil
	}

	var removable []string
	for _, orphan := range state.Orphans {
		if orphan.Removable {
			removable = append(removable, orphan.Name)
		} else {
			kept = append(kept, orphan)
		}
	}
	if len(removable) > 0 {
		outcome = fmt.Sprintf("; %d no longer required and pruned", len(removable))
	}
	if len(kept) > 0 {
		outcome += fmt.Sprintf("; %d no longer planned, but kept until other certificates in Key Vault cover "+
			"every hostname on them, and for at least a day", len(kept))
	}
	return outcome, kept, r.Certificates.Remove(ctx, policy.Spec.CertificateNamespace, policy.Name, removable)
}

// found says in words what the discovery pass came to.
func found(state app.DesiredState) string {
	message := fmt.Sprintf("%d certificate(s) required from %d discovered hostname(s)",
		len(state.Certificates), len(state.DiscoveredHosts))
	uncovered := 0
	for _, count := range state.SkipCounts.Uncovered() {
		uncovered += count
	}
	if uncovered > 0 {
		message += fmt.Sprintf("; %d hostname(s) in the zones not covered, see status.skippedHosts", uncovered)
	}
	return message
}

// listErrors puts several errors into one message.
func listErrors(errs []error) string {
	var parts []string
	for _, err := range truncate(errs, maxReportedErrors) {
		parts = append(parts, err.Error())
	}
	if more := len(errs) - len(parts); more > 0 {
		parts = append(parts, fmt.Sprintf("and %d more", more))
	}
	return strings.Join(parts, "; ")
}

// discoveryDoubt explains why this pass may have missed hostnames, or returns ""
// when it can be trusted. While it cannot, nothing is taken away because of it:
// no certificate, no name on one, and no listener from the list in status.
//
// All cases refuse rather than trying to tell apart states that genuinely look
// identical from inside the operator.
func (r *WildcardCertificatePolicyReconciler) discoveryDoubt(
	policy *v1alpha1.WildcardCertificatePolicy, state app.DesiredState,
) string {
	if len(state.Certificates) == 0 && state.SkipCounts[domain.ReasonMaxCertificates] > 0 {
		return "certificates of the last 24 hours that are not planned any more take all places of maxCertificates; " +
			"raise it, or wait until they are a day old"
	}
	// A plan with nothing in it means either the cluster routes nothing at all
	// or discovery is misconfigured -- a namespaceSelector matching no
	// namespace, or every source switched off. Those are the same observation,
	// and one of them costs every issued certificate.
	if len(state.Certificates) == 0 && len(state.Orphans) > 0 {
		return "the discovery pass planned no certificates at all, which cannot be told apart " +
			"from a misconfiguration; set issueZoneWildcards to plan the wildcard of every zone without discovery"
	}
	// The same, but with issueZoneWildcards, which plans no other name.
	if len(state.DiscoveredHosts) == 0 && missesNames(state) {
		return "the discovery pass found no hostnames at all, which cannot be told apart from a misconfiguration"
	}
	if len(state.TooLarge) > 0 {
		return fmt.Sprintf("%s has too many hostnames, so the discovered set is incomplete until it is split up", state.TooLarge[0])
	}
	return r.missingSource(policy)
}

// missesNames reports whether the plan lacks a name that a hostname could bring back.
func missesNames(state app.DesiredState) bool {
	return slices.ContainsFunc(state.Orphans, func(orphan domain.Orphan) bool { return !orphan.ZoneGone }) ||
		slices.ContainsFunc(state.Certificates, func(cert app.DesiredCertificate) bool { return len(cert.KeptNames) > 0 })
}

// missingSource names a source the policy asked for but which the operator could
// not watch, which makes the view partial by construction. Gateway API is the
// live case: its watches are established only if the CRDs are served at startup,
// so a restart before they are registered silently narrows discovery.
func (r *WildcardCertificatePolicyReconciler) missingSource(policy *v1alpha1.WildcardCertificatePolicy) string {
	discovery := policy.Spec.Discovery
	if !r.HTTPRoutesAvailable && explicitlyEnabled(discovery, func(d *v1alpha1.DiscoverySpec) *bool { return d.HTTPRoutes }) {
		return "discovery.httpRoutes is enabled but the Gateway API CRDs were absent when the operator started, " +
			"so the discovered set is incomplete"
	}
	if !r.GatewaysAvailable && explicitlyEnabled(discovery, func(d *v1alpha1.DiscoverySpec) *bool { return d.Gateways }) {
		return "discovery.gateways is enabled but the Gateway API CRDs were absent when the operator started, " +
			"so the discovered set is incomplete"
	}
	return ""
}

// recordPlan writes the plan into status. doubt says why the pass cannot be
// trusted, if it cannot.
func (r *WildcardCertificatePolicyReconciler) recordPlan(
	policy *v1alpha1.WildcardCertificatePolicy, state app.DesiredState, doubt string,
) {
	now := metav1.NewTime(r.Clock.Now())
	policy.Status.ObservedGeneration = policy.Generation
	policy.Status.DiscoveredHosts = int32(len(state.DiscoveredHosts))
	policy.Status.SkippedHostCount = int32(state.SkipCounts.Total())
	policy.Status.LastDiscoveryTime = &now

	if doubt == "" {
		setTrue(&policy.Status.Conditions, v1alpha1.ConditionDiscovered, ReasonSynced, found(state), policy.Generation)
	} else {
		setFalse(&policy.Status.Conditions, v1alpha1.ConditionDiscovered, ReasonDiscoveryIncomplete,
			found(state)+"; "+doubt+". Until that is solved, nothing that is in Key Vault leaves the lists in this status",
			policy.Generation)
	}

	required := requiredCertificates(state, policy.Status.RequiredCertificates, doubt != "")
	policy.Status.RequiredCertificateCount = int32(len(required))
	policy.Status.RequiredCertificates = truncate(required, maxReportedCertificates)

	listeners := listenersFor(required, policy.Status.ApplicationGateway)
	// Emitted as data for Terraform or the CLI to apply. The operator holds no
	// ARM permissions and never writes gateway configuration itself.
	policy.Status.ApplicationGateway = &v1alpha1.ApplicationGatewayGuidance{
		Listeners:     truncate(listeners, maxReportedListeners),
		ListenerCount: int32(len(listeners)),
	}

	skipped := truncate(state.Skipped, maxReportedSkippedHosts)
	policy.Status.SkippedHosts = make([]v1alpha1.SkippedHost, 0, len(skipped))
	for _, host := range skipped {
		policy.Status.SkippedHosts = append(policy.Status.SkippedHosts,
			v1alpha1.SkippedHost{Host: host.Host, Reason: host.Message()})
	}

	certificatesRequired.WithLabelValues(policy.Name).Set(float64(len(required)))
	hostsSkipped.WithLabelValues(policy.Name).Set(float64(state.SkipCounts.Total()))
	for reason, count := range state.SkipCounts.Uncovered() {
		hostsUncovered.WithLabelValues(policy.Name, string(reason)).Set(float64(count))
	}
}

// requiredCertificates is the list that status shows.
//
// While discovery is in doubt, what the list had before stays in it, as long as
// its certificate exists and is good for it. Terraform takes the listeners from
// here, so a hostname that is missing for one pass would take its listener down.
func requiredCertificates(
	state app.DesiredState, before []v1alpha1.PlannedCertificate, inDoubt bool,
) []v1alpha1.PlannedCertificate {
	listed := map[string]v1alpha1.PlannedCertificate{}
	if inDoubt {
		for _, cert := range before {
			listed[cert.Name] = cert
		}
	}

	required := make([]v1alpha1.PlannedCertificate, 0, len(state.Certificates))
	for _, cert := range state.Certificates {
		names, kept := slices.Clone(cert.DNSNames), []string(nil)
		for _, name := range listed[cert.Name].DNSNames {
			if !slices.Contains(names, name) && domain.GoodFor(cert.AllNames(), name) {
				names = append(names, name)
			}
		}
		for _, name := range cert.KeptNames {
			if !slices.Contains(names, name) {
				kept = append(kept, name)
			}
		}
		slices.Sort(names)
		required = append(required, v1alpha1.PlannedCertificate{
			Name:             cert.Name,
			Zone:             cert.Zone,
			DNSNames:         truncate(names, maxReportedDNSNames),
			KeptNames:        kept,
			SecretName:       cert.SecretName,
			SecretIdentifier: cert.SecretIdentifier,
		})
	}
	if inDoubt {
		for _, orphan := range state.Orphans {
			if cert, ok := listed[orphan.Name]; ok {
				required = append(required, cert)
			}
		}
		slices.SortStableFunc(required, func(a, b v1alpha1.PlannedCertificate) int { return strings.Compare(a.Name, b.Name) })
	}
	return required
}

// listenersFor says which listeners serve the certificates. before is what the last
// pass said.
//
// Application Gateway takes each hostname once. While discovery is in doubt, two
// certificates can have the same one: the old certificate stays in the list, and a new
// one is planned. Then the listener stays where it is.
func listenersFor(
	required []v1alpha1.PlannedCertificate, before *v1alpha1.ApplicationGatewayGuidance,
) []v1alpha1.ListenerGuidance {
	inUse := map[string]string{}
	if before != nil {
		for _, listener := range before.Listeners {
			for _, name := range listener.Hostnames {
				inUse[name] = listener.KeyVaultSecretID
			}
		}
	}
	serves := map[string]string{}
	for _, cert := range required {
		for _, name := range cert.DNSNames {
			if _, taken := serves[name]; !taken || inUse[name] == cert.SecretIdentifier {
				serves[name] = cert.SecretIdentifier
			}
		}
	}

	var listeners []v1alpha1.ListenerGuidance
	for _, cert := range required {
		var names []string
		for _, name := range cert.DNSNames {
			if serves[name] == cert.SecretIdentifier {
				names = append(names, name)
			}
		}
		// A certificate may carry more names than one listener can serve, so they are
		// split here into sets that can actually be configured.
		for _, group := range domain.SplitListenerHostnames(names) {
			listeners = append(listeners, v1alpha1.ListenerGuidance{Hostnames: group, KeyVaultSecretID: cert.SecretIdentifier})
		}
	}
	return listeners
}

func (r *WildcardCertificatePolicyReconciler) updateStatus(
	ctx context.Context, policy *v1alpha1.WildcardCertificatePolicy,
) error {
	exportReadiness(kindPolicy, policy, policy.Status.Conditions)
	return updateStatus(ctx, r.Client, policy)
}

// SetupWithManager registers the controller and its discovery watches.
func (r *WildcardCertificatePolicyReconciler) SetupWithManager(mgr ctrl.Manager, watches []client.Object) error {
	b := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.WildcardCertificatePolicy{}, builder.WithPredicates(specOrDeletionChanged())).
		Named("wildcardcertificatepolicy").
		WithOptions(controller.Options{ReconciliationTimeout: ReconcileTimeout}).
		// A generated sync resource matters to the policy when it is edited or
		// deleted, or starts or stops being Ready. Its own controller writes status
		// more often than that, once per certificate per resync.
		Owns(&v1alpha1.KeyVaultCertificateSync{}, builder.WithPredicates(
			predicate.Or(specOrDeletionChanged(), readyChanged())))

	// Hostnames are part of the spec. Gateways and routes get new status all the
	// time, which changes nothing here.
	for _, obj := range watches {
		b = b.Watches(obj, r.enqueueAllPolicies(), builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	}
	return b.Complete(r)
}

// routePause is how long a routing change waits for others. A pass looks at every hostname in
// the cluster, so however often somebody changes a route, there is one pass for all of it. And
// the routes of a new app, which come one after the other, lead to one order instead of several.
const routePause = 2 * time.Second

// enqueueAllPolicies re-runs every policy on any routing change. Policies are a
// handful of cluster-scoped objects, so a full sweep is cheaper and simpler than
// working out which policy a given hostname might belong to.
func (r *WildcardCertificatePolicyReconciler) enqueueAllPolicies() handler.EventHandler {
	enqueue := func(ctx context.Context, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
		var list v1alpha1.WildcardCertificatePolicyList
		if err := r.List(ctx, &list); err != nil {
			logf.FromContext(ctx).Error(err, "listing policies for a routing change")
			return
		}
		for i := range list.Items {
			// If it is waiting already, the earlier time counts.
			queue.AddAfter(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])}, routePause)
		}
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, _ event.CreateEvent, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(ctx, queue)
		},
		UpdateFunc: func(ctx context.Context, _ event.UpdateEvent, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(ctx, queue)
		},
		DeleteFunc: func(ctx context.Context, _ event.DeleteEvent, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(ctx, queue)
		},
	}
}

func namespaceSelector(discovery *v1alpha1.DiscoverySpec) *metav1.LabelSelector {
	if discovery == nil {
		return nil
	}
	return discovery.NamespaceSelector
}

// explicitlyEnabled reports whether the field was actually set to true, as
// opposed to merely defaulting to it.
//
// The distinction matters only where the absence of a source should be treated
// as a problem. "httpRoutes: true" written by hand states a requirement; the
// same value arrived at by default states nothing, because it is what every
// policy carries whether or not the cluster runs Gateway API. Using enabled()
// here would withhold pruning on every cluster without Gateway API installed,
// which is most of them.
func explicitlyEnabled(discovery *v1alpha1.DiscoverySpec, pick func(*v1alpha1.DiscoverySpec) *bool) bool {
	if discovery == nil {
		return false
	}
	value := pick(discovery)
	return value != nil && *value
}

// enabled defaults an optional boolean to true, matching the CRD defaults.
func enabled(discovery *v1alpha1.DiscoverySpec, pick func(*v1alpha1.DiscoverySpec) *bool) bool {
	if discovery == nil {
		return true
	}
	value := pick(discovery)
	return value == nil || *value
}

// truncate bounds a status list to what the CRD accepts, without copying.
func truncate[T any](items []T, max int) []T {
	if len(items) <= max {
		return items
	}
	return items[:max]
}
