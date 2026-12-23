package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

// failingVault answers every read with the same error, after it called before.
type failingVault struct {
	app.VaultRepository
	before func(context.Context)
	err    error
}

func (v failingVault) Snapshot(ctx context.Context, _ app.VaultRef) (domain.VaultSnapshot, error) {
	if v.before != nil {
		v.before(ctx)
	}
	if ctx.Err() != nil {
		return domain.VaultSnapshot{}, ctx.Err()
	}
	return domain.VaultSnapshot{}, v.err
}

func bundleFor(t *testing.T, dnsNames ...string) *domain.Bundle {
	t.Helper()
	leaf := testutil.NewRootCA(t, "test root").Issue(t, testutil.LeafOptions{
		DNSNames: dnsNames, NotBefore: fixedClock{}.Now().Add(-time.Hour), NotAfter: fixedClock{}.Now().Add(time.Hour),
	})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func testSync(name string) *v1alpha1.KeyVaultCertificateSync {
	sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: certsNS, Name: name, Generation: 1}}
	sync.Spec.KeyVault = v1alpha1.KeyVaultSpec{Name: "my-vault", CertificateName: name}
	sync.Spec.Source.SecretRef.Name = name + "-tls"
	return sync
}

// A pass that hangs is ended after two minutes. It has to say so, or the resource
// goes on saying Ready for as long as Key Vault cannot be reached. A pass that ends
// because its pod is replaced says nothing: the resource is fine.
func TestAPassThatIsCutOff(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		end  func(context.Context, context.CancelFunc)
		want metav1.ConditionStatus
	}{
		{"out of time", func(ctx context.Context, _ context.CancelFunc) { <-ctx.Done() }, metav1.ConditionFalse},
		{"the pod is replaced", func(_ context.Context, stop context.CancelFunc) { stop() }, metav1.ConditionTrue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stopping, stop := context.WithCancel(t.Context())
			defer stop()

			policy, sync := testPolicy("x.com"), testSync("hangs")
			setTrue(&policy.Status.Conditions, v1alpha1.ConditionReady, ReasonSynced, "", 1)
			setTrue(&sync.Status.Conditions, v1alpha1.ConditionReady, ReasonSynced, "", 1)
			end := func(ctx context.Context) { tc.end(ctx, stop) }
			c := newCluster(t, interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if _, ok := list.(*networkingv1.IngressList); ok {
						end(ctx)
						return ctx.Err()
					}
					return c.List(ctx, list, opts...)
				},
				SubResourceUpdate: func(ctx context.Context, c client.Client, part string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
					if ctx.Err() != nil {
						return ctx.Err() // as a real API client does
					}
					return c.SubResource(part).Update(ctx, obj, opts...)
				},
			}, policy, sync)
			syncs := &KeyVaultCertificateSyncReconciler{
				Client: c.Client, Recorder: c.recorder, Clock: fixedClock{},
				Source: oneBundle{bundleFor(t, "hangs.x.com")}, Vault: failingVault{before: end},
			}

			for obj, reconcile := range map[client.Object]func(context.Context, ctrl.Request) (ctrl.Result, error){
				sync: syncs.Reconcile, policy: c.policies.Reconcile,
			} {
				// The deadline of the pass, inside the life of the operator.
				ctx, cancel := context.WithTimeout(stopping, 50*time.Millisecond)
				if tc.want == metav1.ConditionTrue {
					ctx, cancel = context.WithCancel(t.Context())
					stop = cancel
				}
				if _, err := reconcile(ctx, requestFor(obj)); err == nil {
					t.Errorf("%T: Reconcile() succeeded, want another try", obj)
				}
				cancel()
				if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), obj); err != nil {
					t.Fatal(err)
				}
			}

			wantEvents := 0
			if tc.want == metav1.ConditionFalse {
				wantEvents = 2
			}
			if got := c.recorded(); len(got) != wantEvents {
				t.Errorf("events = %q, want %d", got, wantEvents)
			}
			for _, conditions := range [][]metav1.Condition{policy.Status.Conditions, sync.Status.Conditions} {
				got := meta.FindStatusCondition(conditions, v1alpha1.ConditionReady)
				if got.Status != tc.want {
					t.Errorf("Ready = %+v, want %s", got, tc.want)
				}
				if tc.want == metav1.ConditionFalse && !strings.Contains(got.Message, context.DeadlineExceeded.Error()) {
					t.Errorf("message = %q, want it to say %q", got.Message, context.DeadlineExceeded)
				}
			}
		})
	}
}

// Somebody who edits a generated resource at the same moment is no reason to say
// that the policy is not Ready, which would hold back whatever Flux has waiting.
func TestAConflictIsNoReason(t *testing.T) {
	t.Parallel()
	conflict := apierrors.NewConflict(schema.GroupResource{Resource: "certificates"}, "wildcard-a-com", errors.New("changed meanwhile"))
	refused := errors.New("the webhook says no")
	for _, tc := range []struct {
		name    string
		answers map[string]error
		want    metav1.ConditionStatus
		message string
	}{
		{"alone", map[string]error{"wildcard-a-com": conflict}, metav1.ConditionTrue, "as before"},
		{"with a real reason", map[string]error{"wildcard-a-com": conflict, "wildcard-b-com": refused}, metav1.ConditionFalse,
			"ensuring certificate certs/wildcard-b-com: " + refused.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := testPolicy("a.com", "b.com")
			setTrue(&policy.Status.Conditions, v1alpha1.ConditionReady, ReasonSynced, "as before", 1)
			c := newCluster(t, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if err := tc.answers[obj.GetName()]; err != nil {
						return err
					}
					return c.Create(ctx, obj, opts...)
				},
			}, policy, routes("www.a.com", "www.b.com"))

			got, _, err := c.pass(t)
			if err == nil {
				t.Error("Reconcile() succeeded, want another try")
			}
			if condition := ready(got); condition.Status != tc.want || condition.Message != tc.message {
				t.Errorf("Ready = %+v, want %s with %q", condition, tc.want, tc.message)
			}
		})
	}
}

// The operator sees only some namespaces, and used to try this one forever.
func TestAPolicyForANamespaceNobodyWatches(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		watched []string
		want    metav1.ConditionStatus
	}{
		{nil, metav1.ConditionTrue},
		{[]string{"apps", certsNS}, metav1.ConditionTrue},
		{[]string{"apps", "web"}, metav1.ConditionFalse},
	} {
		c := newCluster(t, interceptor.Funcs{}, testPolicy("x.com"), routes("www.x.com"))
		c.policies.WatchNamespaces = tc.watched
		policy, result, err := c.pass(t)
		if err != nil || result.RequeueAfter == 0 {
			t.Errorf("%v: Reconcile() = %+v, %v; want no backoff", tc.watched, result, err)
		}
		condition := ready(policy)
		if condition.Status != tc.want {
			t.Errorf("%v: Ready = %+v, want %s", tc.watched, condition, tc.want)
		}
		if tc.want == metav1.ConditionTrue {
			continue
		}
		if condition.Reason != ReasonConfigInvalid || policy.Status.ObservedGeneration != policy.Generation {
			t.Errorf("Ready = %+v for generation %d, want %s", condition, policy.Status.ObservedGeneration, ReasonConfigInvalid)
		}
		for _, part := range []string{`"certs" is not one of [apps, web]`, "--watch-namespaces"} {
			if !strings.Contains(condition.Message, part) {
				t.Errorf("message = %q, want it to contain %q", condition.Message, part)
			}
		}
		if got := c.recorded(); len(got) != 1 || !strings.HasPrefix(got[0], "Warning ConfigInvalid ") {
			t.Errorf("events = %q, want one with the reason of the condition", got)
		}
	}
}

// brokenMapper stops answering after a number of questions.
type brokenMapper struct {
	meta.RESTMapper
	left int
	err  error
}

func (m *brokenMapper) RESTMapping(kind schema.GroupKind, versions ...string) (*meta.RESTMapping, error) {
	if m.left--; m.left < 0 {
		return nil, m.err
	}
	return m.RESTMapper.RESTMapping(kind, versions...)
}

// Nobody could see why nothing was issued: the condition stayed as it was.
func TestAPolicySaysWhenTheAPIServerDoesNotAnswer(t *testing.T) {
	t.Parallel()
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{cmapi.SchemeGroupVersion})
	mapper.Add(cmapi.SchemeGroupVersion.WithKind("Certificate"), meta.RESTScopeNamespace)
	c := newCluster(t, interceptor.Funcs{}, testPolicy("x.com"), routes("www.x.com"))
	down := errors.New("the API server is down")
	// The first question comes while planning.
	c.policies.Certificates = kube.NewCertificateWriter(c.Client, &brokenMapper{RESTMapper: mapper, left: 1, err: down})

	policy, _, err := c.pass(t)
	if !errors.Is(err, down) {
		t.Errorf("Reconcile() = %v, want another try", err)
	}
	if condition := ready(policy); condition.Status != metav1.ConditionFalse || condition.Reason != ReasonIssuanceFailed ||
		!strings.Contains(condition.Message, down.Error()) {
		t.Errorf("Ready = %+v, want False because of %s", condition, ReasonIssuanceFailed)
	}
	if policy.Status.RequiredCertificateCount != 1 {
		t.Errorf("requiredCertificateCount = %d, want the plan to be kept", policy.Status.RequiredCertificateCount)
	}
}

func TestAPolicyWithoutCertManager(t *testing.T) {
	t.Parallel()
	c := newCluster(t, interceptor.Funcs{}, testPolicy("x.com"), routes("www.x.com"))
	c.policies.Certificates = kube.NewCertificateWriter(c.Client, meta.NewDefaultRESTMapper(nil))
	policy, result, err := c.pass(t)
	if err != nil || result.RequeueAfter == 0 {
		t.Errorf("Reconcile() = %+v, %v; want no backoff", result, err)
	}
	for _, kind := range []string{v1alpha1.ConditionReady, v1alpha1.ConditionCertManagerAvailable, v1alpha1.ConditionCertificatesReady} {
		if got := meta.FindStatusCondition(policy.Status.Conditions, kind); got == nil || got.Status != metav1.ConditionFalse || got.Reason != ReasonCertManagerMissing {
			t.Errorf("%s = %+v, want False because of %s", kind, got, ReasonCertManagerMissing)
		}
	}
}

func TestHostnamesWithoutACertificateAreCounted(t *testing.T) {
	// Not parallel: it asserts on package-level metrics.
	t.Cleanup(hostsUncovered.Reset)
	policy := testPolicy("x.com", "y.com")
	policy.Spec.MaxCertificates = 1
	c := newCluster(t, interceptor.Funcs{}, policy,
		routes("www.x.com", "www.y.com", "a.ab--c.x.com", "www.elsewhere.org", "www.elsewhere.net"))

	got, _, err := c.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	if want := "; 2 hostname(s) in the zones not covered, see status.skippedHosts"; !strings.Contains(ready(got).Message, want) {
		t.Errorf("message = %q, want it to contain %q", ready(got).Message, want)
	}
	want := map[string]float64{"malformed": 0, "not_issuable": 1, "max_certificates": 1, "max_dns_names": 0}
	if counts := series(t, hostsUncovered, "reason", policyName); !maps.Equal(counts, want) {
		t.Errorf("certsync_hosts_uncovered = %v, want %v", counts, want)
	}
}

// After a restart the metrics are empty. If the first passes fail, status is the
// only thing that knows when the certificate in Key Vault expires.
func TestMetricsComeBackAfterARestart(t *testing.T) {
	// Not parallel: it asserts on package-level metrics.
	vectors := []interface{ Reset() }{notReadySince, certificateNotAfter, lastSuccessTimestamp, syncTotal}
	reset := func() {
		for _, vector := range vectors {
			vector.Reset()
		}
	}
	reset()
	t.Cleanup(reset)

	policy, sync := testPolicy("x.com"), testSync("by-hand")
	since := metav1.NewTime(time.Unix(1_650_000_000, 0))
	sync.Status = v1alpha1.KeyVaultCertificateSyncStatus{
		CertificateName: "by-hand", NotAfter: &metav1.Time{Time: time.Unix(1_710_000_000, 0)},
		LastSyncTime: &metav1.Time{Time: time.Unix(1_640_000_000, 0)},
	}
	for _, conditions := range []*[]metav1.Condition{&policy.Status.Conditions, &sync.Status.Conditions} {
		*conditions = []metav1.Condition{{
			Type: v1alpha1.ConditionReady, Status: metav1.ConditionFalse, Reason: "Before", LastTransitionTime: since,
		}}
	}
	c := newCluster(t, interceptor.Funcs{}, policy, sync, routes("www.x.com"))
	var during map[string]float64
	syncs := &KeyVaultCertificateSyncReconciler{
		Client: c.Client, Recorder: c.recorder, Clock: fixedClock{}, Source: oneBundle{bundleFor(t, "www.x.com")},
		Vault: failingVault{err: errors.New("503"), before: func(context.Context) { during = series(t, certificateNotAfter, "certificate", "by-hand") }},
	}

	if _, err := syncs.Reconcile(t.Context(), requestFor(sync)); err == nil {
		t.Fatal("Reconcile() succeeded, want it to fail")
	}
	// The alerts select by this name and by the names of the kinds.
	if got := series(t, syncTotal, "result", "by-hand"); !maps.Equal(got, map[string]float64{"error": 1}) {
		t.Errorf("syncs = %v, want one error", got)
	}
	expiry := map[string]float64{"by-hand": 1_710_000_000}
	if after := series(t, certificateNotAfter, "certificate", "by-hand"); !maps.Equal(during, expiry) || !maps.Equal(after, expiry) {
		t.Errorf("expiry = %v during the pass and %v after it, want %v", during, after, expiry)
	}
	if got := series(t, lastSuccessTimestamp, "name", "by-hand"); got["by-hand"] != 1_640_000_000 {
		t.Errorf("last success = %v, want the one in status", got)
	}
	if got := series(t, notReadySince, "kind", "by-hand", policyName); !maps.Equal(got, map[string]float64{"KeyVaultCertificateSync": 1_650_000_000}) {
		t.Errorf("not ready since %v, want what the sync says", got)
	}

	// Now both succeed.
	syncs.Vault = &emptyVault{}
	if _, err := syncs.Reconcile(t.Context(), requestFor(sync)); err != nil {
		t.Fatal(err)
	}
	c.policies.WatchNamespaces = []string{"another"}
	if _, _, err := c.pass(t); err != nil {
		t.Fatal(err)
	}
	if got := series(t, notReadySince, "kind", "by-hand", policyName); !maps.Equal(got, map[string]float64{"WildcardCertificatePolicy": 1_650_000_000}) {
		t.Errorf("not ready since %v, want only what the policy says", got)
	}
	if got := series(t, lastSuccessTimestamp, "name", "by-hand"); got["by-hand"] != float64(fixedClock{}.Now().Unix()) {
		t.Errorf("last success = %v, want now", got)
	}
	c.policies.WatchNamespaces = nil
	if _, _, err := c.pass(t); err != nil {
		t.Fatal(err)
	}
	if got := series(t, notReadySince, "kind", "by-hand", policyName); len(got) != 0 {
		t.Errorf("not ready since %v, want nothing", got)
	}
}

// While cert-manager works, the Secret is missing in every pass. That is worth one
// line, and status has to be about the current spec all the same.
func TestASyncWaitsQuietly(t *testing.T) {
	t.Parallel()
	sync := testSync("waits")
	sync.Generation = 7
	c := newCluster(t, interceptor.Funcs{}, sync)
	syncs := &KeyVaultCertificateSyncReconciler{
		Client: c.Client, Recorder: c.recorder, Clock: fixedClock{}, Source: kube.NewSecretSource(c.Client),
	}
	var log bytes.Buffer
	ctx := logf.IntoContext(t.Context(), zap.New(zap.WriteTo(&log)))
	for range 3 {
		if result, err := syncs.Reconcile(ctx, requestFor(sync)); err != nil || result.RequeueAfter == 0 {
			t.Fatalf("Reconcile() = %+v, %v; want no backoff", result, err)
		}
	}
	if got := log.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "waiting for the source certificate") {
		t.Errorf("the log says %q, want one line", got)
	}

	if err := c.Get(t.Context(), client.ObjectKeyFromObject(sync), sync); err != nil {
		t.Fatal(err)
	}
	condition := meta.FindStatusCondition(sync.Status.Conditions, v1alpha1.ConditionReady)
	if condition.Reason != ReasonSourceNotFound || !strings.Contains(condition.Message, "kubectl describe certificate -n certs;") {
		t.Errorf("Ready = %+v, want %s and where to look", condition, ReasonSourceNotFound)
	}
	if sync.Status.ObservedGeneration != 7 {
		t.Errorf("observedGeneration = %d, want 7", sync.Status.ObservedGeneration)
	}
}

// The API server refuses a status with more names, and then the sync would report
// nothing at all.
func TestASyncReportsAtMostTheNamesThatFit(t *testing.T) {
	t.Parallel()
	var names []string
	for i := range maxReportedDNSNames + 20 {
		names = append(names, fmt.Sprintf("host-%03d.x.com", i))
	}
	sync := testSync("wide")
	c := newCluster(t, interceptor.Funcs{}, sync)
	syncs := &KeyVaultCertificateSyncReconciler{
		Client: c.Client, Recorder: c.recorder, Clock: fixedClock{}, Source: oneBundle{bundleFor(t, names...)}, Vault: &emptyVault{},
	}
	if _, err := syncs.Reconcile(t.Context(), requestFor(sync)); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(sync), sync); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sync.Status.DNSNames, names[:maxReportedDNSNames]) {
		t.Errorf("status lists %d names, want the first %d", len(sync.Status.DNSNames), maxReportedDNSNames)
	}
}

func TestAPolicyReportsAtMostTheRetainedCertificatesThatFit(t *testing.T) {
	t.Parallel()
	objects := []client.Object{testPolicy("x.com"), routes("www.x.com")}
	for i := range maxReportedCertificates + 20 {
		objects = append(objects, issued(fmt.Sprintf("old-%03d", i), "*.old.com")...)
	}
	policy, _, err := newCluster(t, interceptor.Funcs{}, objects...).pass(t)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(policy.Status.RetainedCertificates); got != maxReportedCertificates {
		t.Errorf("status lists %d retained certificates, want %d", got, maxReportedCertificates)
	}
}
