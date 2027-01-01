package controller

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
)

var (
	created = metav1.NewTime(time.Unix(1_600_000_000, 0))
	changed = metav1.NewTime(time.Unix(1_650_000_000, 0))
)

// certificateLike returns a Certificate with this Ready condition, which cert-manager
// set for generation 1.
func certificateLike(name string, generation int64, ready cmmeta.ConditionStatus) *cmapi.Certificate {
	cert := &cmapi.Certificate{ObjectMeta: issuedMeta(name)}
	cert.CreationTimestamp, cert.Generation = created, generation
	cert.Spec.IssuerRef = cmmeta.IssuerReference{Name: "letsencrypt", Kind: "ClusterIssuer"}
	if ready != "" {
		cert.Status.Conditions = []cmapi.CertificateCondition{{
			Type: cmapi.CertificateConditionReady, Status: ready, Reason: "CertManagerSays", Message: "what it says",
			LastTransitionTime: &changed, ObservedGeneration: 1,
		}}
	}
	return cert
}

// syncLike does the same for a sync resource and the operator.
func syncLike(name string, generation int64, ready metav1.ConditionStatus) *v1alpha1.KeyVaultCertificateSync {
	sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: issuedMeta(name)}
	sync.CreationTimestamp, sync.Generation = created, generation
	if ready != "" {
		sync.Status.Conditions = []metav1.Condition{{
			Type: v1alpha1.ConditionReady, Status: ready, Reason: "SyncSays", Message: "what went wrong",
			LastTransitionTime: changed, ObservedGeneration: 1,
		}}
	}
	return sync
}

// The condition, its message and the metric have to say the same.
func TestRecordCertificates(t *testing.T) {
	// Not parallel: it asserts on package-level metrics.
	t.Cleanup(certificatePendingSince.Reset)

	made := func(name string, certificate *cmapi.Certificate, sync *v1alpha1.KeyVaultCertificateSync) generated {
		return generated{name: name, certificate: certificate, sync: sync}
	}
	good := made("good", certificateLike("good", 1, "True"), syncLike("good", 1, "True"))
	refused := certificateLike("refused", 1, "False")
	refused.Status.LastFailureTime = &created
	refused.Status.Conditions = append(refused.Status.Conditions, cmapi.CertificateCondition{
		Type: cmapi.CertificateConditionIssuing, Status: "False", Message: "the CA refused it\nsee: my page",
	})
	const (
		now     = 1_700_000_000 // fixedClock
		earlier = 1_690_000_000
	)
	retained := func(cert generated) generated {
		cert.retained = true
		return cert
	}

	tests := []struct {
		name    string
		certs   []generated
		before  metav1.ConditionStatus // since earlier
		reason  string                 // empty means that all are ready
		message []string
		pending map[string]float64
		listed  []v1alpha1.RetainedCertificate
	}{
		{name: "nothing is required", message: []string{"0 certificate(s) issued"}},
		{name: "ready", certs: []generated{good}, message: []string{"1 certificate(s) issued and in Key Vault"}},
		{
			name:  "nobody has worked on it",
			certs: []generated{made("new", certificateLike("new", 1, ""), syncLike("new", 1, ""))}, reason: ReasonNotIssued,
			message: []string{"1 of 1 certificate(s) not ready, first new: nothing has worked on it yet"},
			pending: map[string]float64{"new": 1_600_000_000},
		},
		{
			name:  "the CA refused it",
			certs: []generated{made("refused", refused, syncLike("refused", 1, "False"))}, reason: ReasonNotIssued,
			message: []string{
				"first refused: CertManagerSays: what it says", "the last attempt failed at 2020-09-13T12:26:40Z: \"the CA refused it\\nsee: my page\"; " +
					"see: kubectl describe certificate -n certs refused",
			},
			pending: map[string]float64{"refused": 1_650_000_000},
		},
		{
			// cert-manager needs a moment to see the new hostname. Until then the
			// old certificate is Ready, and so is its sync.
			name:  "a new hostname",
			certs: []generated{made("wider", certificateLike("wider", 2, "True"), syncLike("wider", 1, "True"))}, reason: ReasonNotIssued,
			before: "True", message: []string{"nothing has worked on its latest change yet"},
			pending: map[string]float64{"wider": now},
		},
		{
			name:  "a new hostname that nobody has seen for a while",
			certs: []generated{made("wider", certificateLike("wider", 2, "True"), syncLike("wider", 1, "True"))}, reason: ReasonNotIssued,
			before: "False", pending: map[string]float64{"wider": earlier},
		},
		{
			name:  "issued only",
			certs: []generated{made("local", certificateLike("local", 1, "True"), syncLike("local", 1, "False"))}, reason: ReasonNotSynced,
			message: []string{"first local: issued, but its sync is not ready: SyncSays: what went wrong"},
			pending: map[string]float64{"local": 1_650_000_000},
		},
		{
			name:  "in the vault it was meant for before",
			certs: []generated{made("moved", certificateLike("moved", 1, "True"), syncLike("moved", 2, "True"))}, reason: ReasonNotSynced,
			pending: map[string]float64{"moved": now},
		},
		{
			name: "one of the two could not be made", reason: ReasonNotSynced,
			certs: []generated{
				{name: "half", certificate: certificateLike("half", 1, "True"), err: errors.New("no permission for the sync")},
				{name: "none", err: errors.New("no permission for the certificate")},
			},
			message: []string{"2 of 2 certificate(s) not ready, first half: no permission for the sync"},
			pending: map[string]float64{"half": now, "none": now},
		},
		{
			name: "a retained one without an issuer", reason: ReasonNotIssued,
			certs: []generated{
				good, retained(made("expired", certificateLike("expired", 1, "False"), syncLike("expired", 1, "False"))),
				retained(generated{name: "gone", err: errors.New("the Certificate was deleted")}),
			},
			message: []string{"2 of 3 certificate(s) not ready, first expired (retained): CertManagerSays"},
			listed:  []v1alpha1.RetainedCertificate{{Name: "expired", Issuer: "ClusterIssuer/letsencrypt"}, {Name: "gone"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certificatePendingSince.Reset()
			certificatePendingSince.WithLabelValues(policyName, "from-an-earlier-pass").Set(1)
			certificatePendingSince.WithLabelValues("another-policy", "stays").Set(1)
			policy := testPolicy("x.com")
			if tc.before != "" {
				policy.Status.Conditions = []metav1.Condition{{
					Type: v1alpha1.ConditionCertificatesReady, Status: tc.before, LastTransitionTime: metav1.NewTime(time.Unix(earlier, 0)),
				}}
			}
			(&WildcardCertificatePolicyReconciler{Clock: fixedClock{}}).recordCertificates(policy, tc.certs)

			got := meta.FindStatusCondition(policy.Status.Conditions, v1alpha1.ConditionCertificatesReady)
			want, reason := metav1.ConditionTrue, ReasonSynced
			if tc.reason != "" {
				want, reason = metav1.ConditionFalse, tc.reason
			}
			if got == nil || got.Status != want || got.Reason != reason || got.ObservedGeneration != policy.Generation {
				t.Errorf("CertificatesReady = %+v, want %s because of %s", got, want, reason)
			}
			for _, part := range tc.message {
				if !strings.Contains(got.Message, part) {
					t.Errorf("message = %q, want it to contain %q", got.Message, part)
				}
			}
			if !slices.Equal(policy.Status.RetainedCertificates, tc.listed) {
				t.Errorf("retainedCertificates = %+v, want %+v", policy.Status.RetainedCertificates, tc.listed)
			}

			pending := series(t, certificatePendingSince, "certificate", policy.Name, "another-policy")
			if pending["stays"] != 1 {
				t.Error("the series of another policy is gone")
			}
			delete(pending, "stays")
			if !maps.Equal(pending, tc.pending) {
				t.Errorf("pending since %v, want %v", pending, tc.pending)
			}
		})
	}
}

// series returns the values that a metric has now for one of the resources, by one of
// its labels. Other tests leave theirs behind.
func series(t *testing.T, collector prometheus.Collector, label string, resources ...string) map[string]float64 {
	t.Helper()
	registry := prometheus.NewRegistry()
	registry.MustRegister(collector)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]float64{}
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, pair := range metric.GetLabel() {
				labels[pair.GetName()] = pair.GetValue()
			}
			if slices.Contains(resources, labels["policy"]) || slices.Contains(resources, labels["name"]) {
				values[labels[label]] = metric.GetGauge().GetValue() + metric.GetCounter().GetValue()
			}
		}
	}
	return values
}

// Ready says that the policy did its part, and Flux waits for it. Whether the
// certificates are there is a different question.
func TestAPolicyFollowsItsCertificates(t *testing.T) {
	t.Parallel()
	c := newCluster(t, interceptor.Funcs{}, testPolicy("x.com"), routes("www.x.com"))
	check := func(want metav1.ConditionStatus, interval time.Duration) {
		t.Helper()
		policy, result, err := c.pass(t)
		if err != nil {
			t.Fatal(err)
		}
		if ready(policy).Status != metav1.ConditionTrue {
			t.Errorf("Ready = %+v, want True", ready(policy))
		}
		if got := meta.FindStatusCondition(policy.Status.Conditions, v1alpha1.ConditionCertificatesReady); got == nil || got.Status != want {
			t.Errorf("CertificatesReady = %+v, want %s", got, want)
		}
		if result.RequeueAfter < interval || result.RequeueAfter > interval+interval/10 {
			t.Errorf("the next pass comes in %s, want about %s", result.RequeueAfter, interval)
		}
	}
	setStatus := func(obj client.Object, set func()) {
		t.Helper()
		if err := c.Get(t.Context(), client.ObjectKey{Namespace: certsNS, Name: "wildcard-x-com"}, obj); err != nil {
			t.Fatal(err)
		}
		set()
		if err := c.Status().Update(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
	}

	check(metav1.ConditionFalse, PendingInterval)
	var cert cmapi.Certificate
	setStatus(&cert, func() {
		cert.Status.Conditions = []cmapi.CertificateCondition{{Type: cmapi.CertificateConditionReady, Status: cmmeta.ConditionTrue}}
	})
	check(metav1.ConditionFalse, PendingInterval)
	var sync v1alpha1.KeyVaultCertificateSync
	setStatus(&sync, func() { setTrue(&sync.Status.Conditions, v1alpha1.ConditionReady, ReasonSynced, "", 0) })
	check(metav1.ConditionTrue, DefaultDiscoveryInterval)

	// While it is renewed it stays Ready, and a new hostname waits until that is over.
	setStatus(&cert, func() {
		began := metav1.NewTime(c.policies.Clock.Now().Add(-10 * time.Minute))
		cert.Status.Conditions = append(cert.Status.Conditions, cmapi.CertificateCondition{
			Type: cmapi.CertificateConditionIssuing, Status: cmmeta.ConditionTrue, LastTransitionTime: &began,
		})
	})
	check(metav1.ConditionTrue, DefaultDiscoveryInterval)
	another := routes("www.new.x.com")
	another.Name = "new"
	if err := c.Create(t.Context(), another); err != nil {
		t.Fatal(err)
	}
	check(metav1.ConditionTrue, PendingInterval)
}

// Prune keeps a new certificate for a day. Until then it may fail, because nobody wants it.
func TestANewCertificateThatPruneWillRemoveIsNoProblem(t *testing.T) {
	t.Parallel()
	for orphans, want := range map[v1alpha1.OrphanPolicy]string{
		v1alpha1.OrphanPrune: "1 of 1 certificate(s) not ready", v1alpha1.OrphanRetain: "2 of 2 certificate(s) not ready",
	} {
		policy := testPolicy("x.com")
		policy.Spec.Grouping, policy.Spec.OrphanPolicy = v1alpha1.GroupingPerWildcard, orphans
		objects := append(issued("wildcard-typo-x-com", "*.typo.x.com"), policy, routes("www.x.com"))
		objects[0].SetCreationTimestamp(metav1.NewTime(fixedClock{}.Now().Add(-time.Hour)))
		c := newCluster(t, interceptor.Funcs{}, objects...)
		got, _, err := c.pass(t)
		if err != nil {
			t.Fatal(err)
		}
		if certificate, sync := c.exists(t, "wildcard-typo-x-com"); !certificate || !sync || len(got.Status.RetainedCertificates) != 1 {
			t.Errorf("%s: Certificate %v, sync %v, status %+v; want it to stay for now", orphans, certificate, sync, got.Status.RetainedCertificates)
		}
		condition := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionCertificatesReady)
		if condition == nil || !strings.Contains(condition.Message, want) {
			t.Errorf("%s: CertificatesReady = %+v, want %q", orphans, condition, want)
		}
	}
}

// If new certificates that are not planned any more take all places, the reason is not that
// discovery is misconfigured. Nothing leaves the lists in status meanwhile.
func TestNewCertificatesThatTakeAllPlacesAreNamed(t *testing.T) {
	t.Parallel()
	policy := testPolicy("x.com")
	policy.Spec.Grouping, policy.Spec.OrphanPolicy, policy.Spec.MaxCertificates = v1alpha1.GroupingPerWildcard, v1alpha1.OrphanPrune, 1
	objects := append(issued("wildcard-typo-x-com", "*.typo.x.com"), policy, routes("www.x.com"))
	objects[0].SetCreationTimestamp(metav1.NewTime(fixedClock{}.Now().Add(-time.Hour)))
	c := newCluster(t, interceptor.Funcs{}, objects...)
	got, _, err := c.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{v1alpha1.ConditionReady, v1alpha1.ConditionDiscovered} {
		condition := meta.FindStatusCondition(got.Status.Conditions, kind)
		if condition == nil || condition.Status != metav1.ConditionFalse || !strings.Contains(condition.Message, "take all places of maxCertificates") {
			t.Errorf("%s = %+v, want that it names maxCertificates", kind, condition)
		}
	}
	if certificate, sync := c.exists(t, "wildcard-typo-x-com"); !certificate || !sync {
		t.Errorf("Certificate %v, sync %v; want both to stay", certificate, sync)
	}
}

// A retained certificate is renewed by the issuer it was made with. If that goes,
// nobody would notice before it expires.
func TestRetainedCertificatesAreNamed(t *testing.T) {
	t.Parallel()
	policy := testPolicy("x.com", "y.com")
	objects := append(issued("wildcard-y-com", "*.y.com"), policy, routes("www.x.com", "www.y.com"))
	objects[0].(*cmapi.Certificate).Spec.IssuerRef = cmmeta.IssuerReference{Name: "the-old-one"}
	c := newCluster(t, interceptor.Funcs{}, objects...)

	before, _, err := c.pass(t)
	if err != nil || len(before.Status.RequiredCertificates) != 2 || len(before.Status.RetainedCertificates) != 0 {
		t.Fatalf("status = %+v, %v; want two required and none retained", before.Status, err)
	}

	// While discovery is in doubt, status goes on listing the certificate as
	// required. It must not be in both lists.
	before.Spec.Discovery = &v1alpha1.DiscoverySpec{Gateways: new(true)}
	ingress := routes()
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(ingress), ingress); err != nil {
		t.Fatal(err)
	}
	ingress.Spec = routes("www.x.com").Spec
	if err := errors.Join(c.Update(t.Context(), before), c.Update(t.Context(), ingress)); err != nil {
		t.Fatal(err)
	}
	doubtful, _, err := c.pass(t)
	if err != nil || len(doubtful.Status.RequiredCertificates) != 2 || len(doubtful.Status.RetainedCertificates) != 0 {
		t.Errorf("in doubt: status = %+v, %v; want two required and none retained", doubtful.Status, err)
	}

	doubtful.Spec.Discovery = nil
	if err := c.Update(t.Context(), doubtful); err != nil {
		t.Fatal(err)
	}
	after, _, err := c.pass(t)
	want := []v1alpha1.RetainedCertificate{{Name: "wildcard-y-com", Issuer: "ClusterIssuer/letsencrypt"}}
	if err != nil || !slices.Equal(after.Status.RetainedCertificates, want) {
		t.Errorf("retainedCertificates = %+v, %v; want %+v", after.Status.RetainedCertificates, err, want)
	}
}

func TestReadyChanged(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		before, after client.Object
		want          bool
	}{
		{"first result", syncLike("a", 1, ""), syncLike("a", 1, "True"), true},
		{"breaks", syncLike("a", 1, "True"), syncLike("a", 1, "False"), true},
		{"catches up with a change", syncLike("a", 2, "True"), syncLike("a", 1, "True"), true},
		{"still good", syncLike("a", 1, "True"), syncLike("a", 1, "True"), false},
		{"still bad", syncLike("a", 1, ""), syncLike("a", 1, "False"), false},
		{"not a sync", certificateLike("a", 1, "False"), certificateLike("a", 1, "True"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := readyChanged().Update(event.UpdateEvent{ObjectOld: tc.before, ObjectNew: tc.after}); got != tc.want {
				t.Errorf("readyChanged() = %v, want %v", got, tc.want)
			}
		})
	}
}
