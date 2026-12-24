package controller

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/pkcs12"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	notFound := apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, "wildcard-tls")

	// The distinction that matters: a problem with the *data* will not fix
	// itself on retry, so backing off exponentially would spin the queue and
	// bury the signal. A transient failure is worth a backoff.
	tests := []struct {
		name          string
		err           error
		wantReason    string
		wantRetryable bool
	}{
		{
			// Normal while cert-manager is still issuing; the Secret watch wakes
			// the controller the moment it appears.
			name:       "source not issued yet",
			err:        fmt.Errorf("loading: %w", notFound),
			wantReason: ReasonSourceNotFound,
		},
		{"expired", fmt.Errorf("x: %w", domain.ErrExpired), ReasonCertificateExpired, false},
		{"not yet valid", domain.ErrNotYetValid, ReasonCertificateExpired, false},
		{"key mismatch", fmt.Errorf("x: %w", domain.ErrKeyMismatch), ReasonSourceInvalid, false},
		{"no certificates", domain.ErrNoCertificates, ReasonSourceInvalid, false},
		{"no private key", domain.ErrNoPrivateKey, ReasonSourceInvalid, false},
		{"unsupported key", domain.ErrUnsupportedKey, ReasonSourceInvalid, false},
		{"no dns names", domain.ErrNoDNSNames, ReasonSourceInvalid, false},
		{"unusable secret", fmt.Errorf("x: %w", domain.ErrInvalidSource), ReasonSourceInvalid, false},
		{"invalid vault name", domain.ErrInvalidVaultName, ReasonConfigInvalid, false},
		{"invalid zone", domain.ErrInvalidZone, ReasonConfigInvalid, false},
		{"invalid host", domain.ErrInvalidHost, ReasonConfigInvalid, false},
		{"namespace out of reach", fmt.Errorf("x: %w", domain.ErrNamespaceNotWatched), ReasonConfigInvalid, false},
		// A soft-deleted certificate holding the name: only a person can clear it.
		{"not owned", fmt.Errorf("x: %w", domain.ErrVaultCertificateNotOwned), ReasonNotOwned, false},
		{"vault conflict", fmt.Errorf("x: %w", domain.ErrVaultConflict), ReasonVaultConflict, false},
		{
			// Key Vault throttling, an API server hiccup, a network blip.
			name:          "transient",
			err:           errors.New("key vault returned 503"),
			wantReason:    "Fallback",
			wantRetryable: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reason, retryable := classify(tc.err, "Fallback")
			if reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", reason, tc.wantReason)
			}
			if retryable != tc.wantRetryable {
				t.Errorf("retryable = %v, want %v", retryable, tc.wantRetryable)
			}
		})
	}
}

func TestJitterStaysWithinTenPercent(t *testing.T) {
	t.Parallel()
	// Requeues are spread so that many resources do not wake together and hit
	// Key Vault's 300-imports-per-10-seconds throttle in one burst. The spread
	// must never shorten the interval, or the resync would drift faster than
	// configured.
	const base = time.Hour
	for range 200 {
		got := jitter(base)
		if got < base {
			t.Fatalf("jitter(%s) = %s, must never be shorter than the interval", base, got)
		}
		if got > base+base/10 {
			t.Fatalf("jitter(%s) = %s, exceeds the 10%% spread", base, got)
		}
	}

	// A non-positive interval must fall back rather than produce a hot loop.
	if got := jitter(0); got != DefaultResyncInterval {
		t.Errorf("jitter(0) = %s, want the default %s", got, DefaultResyncInterval)
	}
	if got := jitter(-time.Minute); got != DefaultResyncInterval {
		t.Errorf("jitter(-1m) = %s, want the default %s", got, DefaultResyncInterval)
	}
}

// The field used to be a duration in Go, so one value that is none stopped the
// informer, and with it every sync in the cluster.
func TestResyncInterval(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, value string
		want        time.Duration
		problem     bool
	}{
		{"not set", "", time.Hour, false},
		{"zero", "0s", time.Hour, false},
		{"negative", "-1h", time.Hour, false},
		{"explicit", "15m", 15 * time.Minute, false},
		{"as older versions wrote it", "1h0m0s", time.Hour, false},
		{"too short", "5s", time.Minute, false},
		{"days", "1d", time.Hour, true},
		{"no unit", "60", time.Hour, true},
		{"text", "hourly", time.Hour, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, problem := resyncInterval(&v1alpha1.SyncPolicySpec{ResyncInterval: tc.value})
			if got != tc.want || (problem != "") != tc.problem {
				t.Errorf("resyncInterval(%q) = %s, %q, want %s and a problem: %v", tc.value, got, problem, tc.want, tc.problem)
			}
			if tc.problem && !strings.Contains(problem, strconv.Quote(tc.value)) {
				t.Errorf("problem = %q, want it to show the value", problem)
			}
		})
	}
	if got, problem := resyncInterval(nil); got != time.Hour || problem != "" {
		t.Errorf("resyncInterval(nil) = %s, %q, want 1h and no problem", got, problem)
	}
}

// Rewriting an interval in another spelling would change every generated
// resource on an upgrade, and each change wakes a sync.
func TestGeneratedSyncPolicy(t *testing.T) {
	t.Parallel()
	interval := func(value string) *v1alpha1.SyncPolicySpec {
		return &v1alpha1.SyncPolicySpec{ResyncInterval: value, PKCS12Profile: v1alpha1.PKCS12Modern}
	}
	tests := []struct {
		name       string
		want, have *v1alpha1.SyncPolicySpec
		expect     *v1alpha1.SyncPolicySpec
	}{
		{"nothing set", nil, nil, nil},
		{"no longer set", nil, interval("30m"), nil},
		{"new resource", interval("30m"), nil, interval("30m")},
		{"same spelling", interval("30m"), interval("30m"), interval("30m")},
		{"written by v0.1.3", interval("1h"), interval("1h0m0s"), interval("1h0m0s")},
		{"another interval", interval("30m"), interval("1h0m0s"), interval("30m")},
		{"cannot be read", interval("1d"), nil, interval("")},
		{"cannot be read, and the default is there", interval("1d"), interval("1h"), interval("1h")},
		{"somebody broke the resource", interval("1h"), interval("1d"), interval("1h")},
		{"both are broken", interval("1d"), interval("1d"), interval("")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := generatedSyncPolicy(tc.want, tc.have); !reflect.DeepEqual(got, tc.expect) {
				t.Errorf("generatedSyncPolicy() = %+v, want %+v", got, tc.expect)
			}
		})
	}
}

// The API server refuses a status with a longer message, and the resource then goes on
// saying what it said before. A proxy between here and Key Vault can answer with a page.
func TestAMessageFitsIntoACondition(t *testing.T) {
	t.Parallel()
	var conditions []metav1.Condition
	setFalse(&conditions, v1alpha1.ConditionReady, ReasonVaultError, strings.Repeat("x", 40_000), 1)
	if got := len(conditions[0].Message); got != 32768 {
		t.Errorf("the message has %d bytes, want 32768", got)
	}
}

func TestShortenKeepsAnEventWithinTheLimit(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"", "short", strings.Repeat("x", maxEventNote)} {
		if got := shorten(text, maxEventNote); got != text {
			t.Errorf("shorten() changed %d bytes that fit", len(text))
		}
	}
	// Two bytes per character, so the limit falls into the middle of one.
	got := shorten(strings.Repeat("ü", maxEventNote), maxEventNote)
	if len(got) > maxEventNote || !utf8.ValidString(got) || !strings.HasSuffix(got, "ü...") {
		t.Errorf("shorten() = %d bytes, valid: %v, ending in %q", len(got), utf8.ValidString(got), got[len(got)-6:])
	}

	recorder := events.NewFakeRecorder(1)
	emit(recorder, &v1alpha1.WildcardCertificatePolicy{}, "Warning", "Reason", "Action", strings.Repeat("x", 2*maxEventNote))
	if event := <-recorder.Events; len(event) != len("Warning Reason ")+maxEventNote {
		t.Errorf("the note has %d bytes, want %d", len(event)-len("Warning Reason "), maxEventNote)
	}
}

func TestListErrorsStaysReadable(t *testing.T) {
	t.Parallel()
	var errs []error
	for i := range 7 {
		errs = append(errs, fmt.Errorf("certificate %d", i))
	}
	if got, want := listErrors(errs[:2]), "certificate 0; certificate 1"; got != want {
		t.Errorf("listErrors(2) = %q, want %q", got, want)
	}
	want := "certificate 0; certificate 1; certificate 2; certificate 3; certificate 4; and 2 more"
	if got := listErrors(errs); got != want {
		t.Errorf("listErrors(7) = %q, want %q", got, want)
	}
}

func TestPKCS12Profile(t *testing.T) {
	t.Parallel()
	// An unset profile must default to legacy, the 3DES/SHA-1 encoding Azure's
	// own guidance asks for by name.
	if got := pkcs12Profile(nil); got != pkcs12.ProfileLegacy {
		t.Errorf("pkcs12Profile(nil) = %q, want legacy", got)
	}
	if got := pkcs12Profile(&v1alpha1.SyncPolicySpec{}); got != "" {
		t.Errorf("pkcs12Profile(empty) = %q, want the empty profile so the encoder defaults", got)
	}
	got := pkcs12Profile(&v1alpha1.SyncPolicySpec{PKCS12Profile: v1alpha1.PKCS12Modern})
	if got != pkcs12.ProfileModern {
		t.Errorf("pkcs12Profile(modern) = %q, want modern", got)
	}
}

func TestVaultTarget(t *testing.T) {
	t.Parallel()
	// The CRD enforces exactly one of the two, but the resolution order still
	// has to be deterministic.
	if got := vaultTarget(v1alpha1.KeyVaultSpec{Name: "my-vault"}); got != "my-vault" {
		t.Errorf("got %q, want my-vault", got)
	}
	spec := v1alpha1.KeyVaultSpec{VaultURL: "https://my-vault.vault.azure.net"}
	if got := vaultTarget(spec); got != "https://my-vault.vault.azure.net" {
		t.Errorf("got %q, want the URL", got)
	}
}

func TestEnabledDefaultsToTrue(t *testing.T) {
	t.Parallel()
	// Discovery sources are opt-out, so an unset field must read as enabled --
	// otherwise a policy with no discovery block would find nothing at all.
	pick := func(d *v1alpha1.DiscoverySpec) *bool { return d.Ingress }

	if !enabled(nil, pick) {
		t.Error("a nil discovery spec should enable ingress discovery")
	}
	if !enabled(&v1alpha1.DiscoverySpec{}, pick) {
		t.Error("an unset field should enable ingress discovery")
	}

	off := false
	if enabled(&v1alpha1.DiscoverySpec{Ingress: &off}, pick) {
		t.Error("an explicit false should disable ingress discovery")
	}
	on := true
	if !enabled(&v1alpha1.DiscoverySpec{Ingress: &on}, pick) {
		t.Error("an explicit true should enable ingress discovery")
	}
}

func TestHandleOrphansTouchesNothingUnlessItMay(t *testing.T) {
	t.Parallel()
	orphans := app.DesiredState{Orphans: []domain.Orphan{{Name: "a", Removable: true}, {Name: "b"}}}
	tests := []struct {
		name, doubt string
		policy      v1alpha1.OrphanPolicy
		state       app.DesiredState
		want        string
	}{
		{"none", "", v1alpha1.OrphanPrune, app.DesiredState{}, ""},
		// Retain is the default because a listener may still be serving the
		// certificate. The message should say so rather than just "retained".
		{"retain", "", v1alpha1.OrphanRetain, orphans, "2 no longer required and retained (the Key Vault certificate is never deleted)"},
		{"in doubt", "a source is missing", v1alpha1.OrphanPrune, orphans, "2 no longer required and retained despite orphanPolicy: Prune"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := &v1alpha1.WildcardCertificatePolicy{}
			policy.Spec.OrphanPolicy = tc.policy

			// Certificates is nil, so an attempt to delete anything panics.
			got, kept, errs := (&WildcardCertificatePolicyReconciler{}).handleOrphans(t.Context(), policy, tc.state, tc.doubt)
			if !strings.Contains(got, tc.want) || (tc.want == "" && got != "") || len(errs) != 0 {
				t.Errorf("handleOrphans() = %q, %v, want %q", got, errs, tc.want)
			}
			if !slices.Equal(kept, tc.state.Orphans) {
				t.Errorf("kept %v, want all of %v", kept, tc.state.Orphans)
			}
		})
	}
}

// Terraform takes the listeners from status and removes those that are not
// there. A pass that may have missed hostnames must not shorten the list.
func TestRecordPlanKeepsTheListWhileDiscoveryIsInDoubt(t *testing.T) {
	t.Parallel()
	entry := func(name string, dnsNames, kept []string) v1alpha1.PlannedCertificate {
		return v1alpha1.PlannedCertificate{
			Name: name, Zone: "x.com", DNSNames: dnsNames, KeptNames: kept, SecretName: name + "-tls", SecretIdentifier: "https://v/" + name,
		}
	}
	planned := func(name string, dnsNames, kept []string) app.DesiredCertificate {
		return app.DesiredCertificate{
			CertificateRequest: domain.CertificateRequest{Name: name, Zone: "x.com", DNSNames: dnsNames, KeptNames: kept},
			SecretName:         name + "-tls", SecretIdentifier: "https://v/" + name,
		}
	}
	before := []v1alpha1.PlannedCertificate{
		entry("a", []string{"*.x.com", "gone.x.com"}, []string{"long-gone.x.com"}),
		entry("b", []string{"*.b.x.com"}, nil),
		// This one gets wildcards for two of them, and is not good for the last one any more.
		entry("d", []string{"a.d.x.com", "a.e.x.com", "f.x.com"}, nil),
		entry("deleted-by-hand", []string{"*.y.x.com"}, nil),
	}
	state := app.DesiredState{
		Certificates: []app.DesiredCertificate{
			planned("a", []string{"*.x.com"}, []string{"gone.x.com", "long-gone.x.com"}),
			planned("c", []string{"*.c.x.com"}, nil),
			planned("d", []string{"*.d.x.com"}, []string{"*.e.x.com"}),
		},
		Orphans: []domain.Orphan{{Name: "b"}, {Name: "never-listed"}},
	}

	tests := []struct {
		name, doubt string
		want        []v1alpha1.PlannedCertificate
		listeners   []string
		discovered  metav1.ConditionStatus
	}{
		{"in doubt", "a source is missing", []v1alpha1.PlannedCertificate{
			entry("a", []string{"*.x.com", "gone.x.com"}, []string{"long-gone.x.com"}),
			entry("b", []string{"*.b.x.com"}, nil),
			entry("c", []string{"*.c.x.com"}, nil),
			entry("d", []string{"*.d.x.com", "a.d.x.com", "a.e.x.com"}, []string{"*.e.x.com"}),
		}, []string{"*.x.com gone.x.com", "*.b.x.com", "*.c.x.com", "*.d.x.com a.d.x.com a.e.x.com"}, metav1.ConditionFalse},
		{"certain", "", []v1alpha1.PlannedCertificate{
			entry("a", []string{"*.x.com"}, []string{"gone.x.com", "long-gone.x.com"}),
			entry("c", []string{"*.c.x.com"}, nil),
			entry("d", []string{"*.d.x.com"}, []string{"*.e.x.com"}),
		}, []string{"*.x.com", "*.c.x.com", "*.d.x.com"}, metav1.ConditionTrue},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := &v1alpha1.WildcardCertificatePolicy{}
			policy.Status.RequiredCertificates = slices.Clone(before)
			(&WildcardCertificatePolicyReconciler{Clock: fixedClock{}}).recordPlan(policy, state, tc.doubt)

			if got := policy.Status.RequiredCertificates; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("requiredCertificates =\n%+v\nwant\n%+v", got, tc.want)
			}
			if got := policy.Status.RequiredCertificateCount; int(got) != len(tc.want) {
				t.Errorf("requiredCertificateCount = %d, want %d", got, len(tc.want))
			}
			var listeners []string
			for _, listener := range policy.Status.ApplicationGateway.Listeners {
				listeners = append(listeners, strings.Join(listener.Hostnames, " "))
			}
			if !slices.Equal(listeners, tc.listeners) {
				t.Errorf("listeners = %v, want %v", listeners, tc.listeners)
			}
			condition := meta.FindStatusCondition(policy.Status.Conditions, v1alpha1.ConditionDiscovered)
			if condition == nil || condition.Status != tc.discovered || !strings.Contains(condition.Message, tc.doubt) {
				t.Errorf("Discovered = %+v, want %s and the reason %q", condition, tc.discovered, tc.doubt)
			}
		})
	}
}

func TestRecordPlanStaysWithinWhatTheCRDAccepts(t *testing.T) {
	t.Parallel()
	// The API server rejects a status that exceeds the MaxItems on these
	// fields, and a rejected status update is not cosmetic: the policy reports
	// nothing at all, on every pass, until the plan shrinks. Verified against a
	// real API server -- 101 listeners and 101 SANs are both refused.
	const zones = 60
	state := app.DesiredState{
		DiscoveredHosts: make([]string, 500), Skipped: make([]domain.SkippedHost, 80),
		SkipCounts: domain.SkipCounts{domain.ReasonMalformed: 5000},
	}
	for i := range zones {
		// Six SANs is two listeners each, so this alone is past the 100 the
		// field allows -- and past what one gateway can serve.
		sans := make([]string, 6)
		for j := range sans {
			sans[j] = fmt.Sprintf("*.s%d.z%d.com", j, i)
		}
		state.Certificates = append(state.Certificates, app.DesiredCertificate{
			CertificateRequest: domain.CertificateRequest{
				Name:     fmt.Sprintf("wildcard-z%d-com", i),
				Zone:     fmt.Sprintf("z%d.com", i),
				DNSNames: sans,
			},
			SecretName:       "tls",
			SecretIdentifier: "https://v.vault.azure.net/secrets/c",
		})
	}
	// One certificate carrying more SANs than the report can hold. The planner
	// allows no more than fit.
	oversized := make([]string, 150)
	for i := range oversized {
		oversized[i] = fmt.Sprintf("*.wide%d.com", i)
	}
	state.Certificates[0].DNSNames = oversized

	r := &WildcardCertificatePolicyReconciler{Clock: fixedClock{}}
	policy := &v1alpha1.WildcardCertificatePolicy{}
	r.recordPlan(policy, state, "")

	if got := len(policy.Status.ApplicationGateway.Listeners); got > maxReportedListeners {
		t.Errorf("reported %d listeners, more than the %d the CRD allows", got, maxReportedListeners)
	}
	// Truncating without saying so would read as "this plan fits on one
	// gateway", which is the opposite of what 120 listeners means.
	// 59 certificates of six SANs (two listeners each) plus one of 100 (twenty).
	if got, want := policy.Status.ApplicationGateway.ListenerCount, int32(59*2+20); got != want {
		t.Errorf("listenerCount = %d, want the true total %d", got, want)
	}
	for _, cert := range policy.Status.RequiredCertificates {
		if got := len(cert.DNSNames); got > maxReportedDNSNames {
			t.Errorf("%s reported %d SANs, more than the %d the CRD allows",
				cert.Name, got, maxReportedDNSNames)
		}
	}
	if got, want := policy.Status.RequiredCertificateCount, int32(zones); got != want {
		t.Errorf("requiredCertificateCount = %d, want %d", got, want)
	}
	if got := len(policy.Status.SkippedHosts); got > maxReportedSkippedHosts || policy.Status.SkippedHostCount != 5000 {
		t.Errorf("reported %d skipped hosts of %d, want at most %d of 5000", got, policy.Status.SkippedHostCount, maxReportedSkippedHosts)
	}
}

type fixedClock struct{}

func (fixedClock) Now() time.Time { return time.Unix(1700000000, 0) }

func TestApplyOutcomeDropsTheGaugeOfARenamedCertificate(t *testing.T) {
	// Not parallel: it asserts on package-level metrics.
	//
	// The gauge is labelled by certificate name, so renaming one leaves the old
	// series exported forever -- reporting an expiry that nothing refreshes,
	// which is exactly the signal this metric exists to make trustworthy.
	certificateNotAfter.Reset()
	t.Cleanup(certificateNotAfter.Reset)

	r := &KeyVaultCertificateSyncReconciler{Clock: fixedClock{}}
	sync := &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "wildcard"},
	}
	notAfter := time.Unix(1700000000, 0)

	for _, name := range []string{"wildcard-x-com", "wildcard-y-com"} {
		r.applyOutcome(sync, app.SyncOutcome{Action: domain.ActionImport, CertificateName: name, NotAfter: notAfter})
		exportSync(sync)
	}

	const want = `
# HELP certsync_certificate_not_after_timestamp_seconds Expiry of the synced certificate, in unix seconds.
# TYPE certsync_certificate_not_after_timestamp_seconds gauge
certsync_certificate_not_after_timestamp_seconds{certificate="wildcard-y-com",name="wildcard",namespace="apps"} 1.7e+09
`
	if err := testutil.CollectAndCompare(certificateNotAfter, strings.NewReader(want)); err != nil {
		t.Errorf("the renamed certificate left a stale series behind:\n%v", err)
	}
}

func TestAnObjectThatIsGoneLeavesNoMetrics(t *testing.T) {
	// Not parallel: it asserts on package-level metrics.
	vectors := []*prometheus.MetricVec{
		syncTotal.MetricVec, certificateNotAfter.MetricVec, lastSuccessTimestamp.MetricVec,
		certificatesRequired.MetricVec, hostsSkipped.MetricVec,
		notReadySince.MetricVec, certificatePendingSince.MetricVec, hostsUncovered.MetricVec,
	}
	reset := func() {
		for _, vector := range vectors {
			vector.Reset()
		}
	}
	reset()
	t.Cleanup(reset)

	for _, name := range []string{"gone", "stays"} {
		syncTotal.WithLabelValues("apps", name, "error").Inc()
		syncTotal.WithLabelValues("apps", name, "import").Inc()
		certificateNotAfter.WithLabelValues("apps", name, "wildcard-x-com").Set(1)
		lastSuccessTimestamp.WithLabelValues("apps", name).Set(1)
		certificatesRequired.WithLabelValues(name).Set(1)
		hostsSkipped.WithLabelValues(name).Set(1)
		notReadySince.WithLabelValues(kindSync, "apps", name).Set(1)
		notReadySince.WithLabelValues(kindPolicy, "", name).Set(1)
		certificatePendingSince.WithLabelValues(name, "wildcard-x-com").Set(1)
		hostsUncovered.WithLabelValues(name, "malformed").Set(1)
	}

	c := newCluster(t, interceptor.Funcs{})
	syncs := &KeyVaultCertificateSyncReconciler{Client: c.Client}
	for _, gone := range []types.NamespacedName{{Namespace: "apps", Name: "gone"}, {Namespace: "other", Name: "stays"}} {
		if _, err := syncs.Reconcile(t.Context(), ctrl.Request{NamespacedName: gone}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.policies.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "gone"}}); err != nil {
		t.Fatal(err)
	}

	for collector, want := range map[prometheus.Collector]int{
		syncTotal: 2, certificateNotAfter: 1, lastSuccessTimestamp: 1, certificatesRequired: 1, hostsSkipped: 1,
		notReadySince: 2, certificatePendingSince: 1, hostsUncovered: 1,
	} {
		if got := testutil.CollectAndCount(collector); got != want {
			t.Errorf("%d series left, want %d: %v", got, want, collector)
		}
	}
}

// delayed is a queue that says what waits in it, and for how long.
type delayed struct {
	workqueue.TypedRateLimitingInterface[reconcile.Request]
	waiting map[string]time.Duration
}

func (q delayed) AddAfter(request reconcile.Request, wait time.Duration) {
	q.waiting[request.Name] = wait
}

// Whoever changes routes all the time must not get a pass for each change.
func TestARoutingChangeWaitsForOthers(t *testing.T) {
	t.Parallel()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	r := &WildcardCertificatePolicyReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&v1alpha1.WildcardCertificatePolicy{ObjectMeta: metav1.ObjectMeta{Name: "a"}},
		&v1alpha1.WildcardCertificatePolicy{ObjectMeta: metav1.ObjectMeta{Name: "b"}},
	).Build()}
	events, want := r.enqueueAllPolicies(), map[string]time.Duration{"a": routePause, "b": routePause}
	for name, happen := range map[string]func(delayed){
		"create": func(q delayed) { events.Create(t.Context(), event.CreateEvent{}, q) },
		"update": func(q delayed) { events.Update(t.Context(), event.UpdateEvent{}, q) },
		"delete": func(q delayed) { events.Delete(t.Context(), event.DeleteEvent{}, q) },
	} {
		q := delayed{waiting: map[string]time.Duration{}}
		if happen(q); !maps.Equal(q.waiting, want) {
			t.Errorf("after a %s these wait: %v, want %v", name, q.waiting, want)
		}
	}
}
