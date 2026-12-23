package controller

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

// One warning must not hide another, and only a disabled certificate is one that
// no listener can serve.
func TestApplyOutcomeReportsEveryWarning(t *testing.T) {
	t.Parallel()
	const available = "certificate is available at https://v/secrets/c"
	disabled := domain.Warning{Reason: domain.ReasonDisabledInVault, Message: "it is disabled"}
	one := domain.Warning{Reason: "One", Message: "look at this"}
	two := domain.Warning{Reason: "Two", Message: "and at that"}

	tests := []struct {
		name     string
		warnings []domain.Warning
		ready    metav1.ConditionStatus
		reason   string
		message  string
		events   []string
	}{
		{"none", nil, metav1.ConditionTrue, ReasonSynced, available, nil},
		{
			"two, and a listener can serve it", []domain.Warning{one, two},
			metav1.ConditionTrue, ReasonSynced, available + "; One: look at this; Two: and at that",
			[]string{"Warning One look at this", "Warning Two and at that"},
		},
		{
			"disabled, and not the first in the list", []domain.Warning{one, disabled},
			metav1.ConditionFalse, domain.ReasonDisabledInVault, "One: look at this; DisabledInVault: it is disabled",
			[]string{"Warning One look at this", "Warning DisabledInVault it is disabled"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			recorder := events.NewFakeRecorder(10)
			sync := &v1alpha1.KeyVaultCertificateSync{}
			(&KeyVaultCertificateSyncReconciler{Clock: fixedClock{}, Recorder: recorder}).applyOutcome(sync, app.SyncOutcome{
				Action: domain.ActionNone, SecretIdentifier: "https://v/secrets/c", Warnings: tc.warnings,
			})

			if !meta.IsStatusConditionTrue(sync.Status.Conditions, v1alpha1.ConditionSynced) {
				t.Errorf("Synced is not True, although the vault holds the certificate: %+v", sync.Status.Conditions)
			}
			ready := meta.FindStatusCondition(sync.Status.Conditions, v1alpha1.ConditionReady)
			if ready == nil || ready.Status != tc.ready || ready.Reason != tc.reason || ready.Message != tc.message {
				t.Errorf("Ready = %+v\nwant %s, %s, %q", ready, tc.ready, tc.reason, tc.message)
			}
			if got := (&cluster{recorder: recorder}).recorded(); !slices.Equal(got, tc.events) {
				t.Errorf("events = %q, want %q", got, tc.events)
			}
		})
	}
}

// oneVault is a Key Vault with one certificate in it. A test says what it holds.
type oneVault struct {
	holds   domain.VaultSnapshot
	reads   int
	imports int
}

func (v *oneVault) Snapshot(context.Context, app.VaultRef) (domain.VaultSnapshot, error) {
	v.reads++
	return v.holds, nil
}

func (v *oneVault) Import(context.Context, app.VaultRef, app.ImportRequest) (app.ImportResult, error) {
	v.imports++
	return app.ImportResult{Version: "v1"}, nil
}

// put has the vault hold this leaf, tagged as synced from the Secret certs/tls.
func (v *oneVault) put(t *testing.T, leaf *testutil.Leaf, enabled bool) {
	t.Helper()
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatal(err)
	}
	v.holds = domain.VaultSnapshot{
		Exists: true, Enabled: enabled, Thumbprint: bundle.Thumbprint(), ChainDigest: bundle.ChainDigest(),
		NotAfter: bundle.NotAfter(), ManagedSource: certsNS + "/tls",
	}
}

func tlsSecret(t *testing.T, leaf *testutil.Leaf) *corev1.Secret {
	t.Helper()
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: certsNS, Name: "tls"},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey: leaf.CertPEM(t), corev1.TLSPrivateKeyKey: leaf.KeyPEM(t, testutil.PKCS8),
		},
	}
}

// syncOf is a resource that syncs the Secret certs/tls to vaultURL.
func syncOf(vaultURL string) *v1alpha1.KeyVaultCertificateSync {
	sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: certsNS, Name: "sync"}}
	sync.Spec.Source.SecretRef.Name = "tls"
	sync.Spec.KeyVault.VaultURL = vaultURL
	return sync
}

func (c *cluster) syncsTo(vault *oneVault) *KeyVaultCertificateSyncReconciler {
	return &KeyVaultCertificateSyncReconciler{
		Client: c, Recorder: c.recorder, Source: kube.NewSecretSource(c), Vault: vault, Clock: app.RealClock{},
	}
}

// What one pass writes to status is what the next one compares Key Vault with.
func TestASyncTellsWhatHappenedInKeyVaultSinceTheLastPass(t *testing.T) {
	t.Parallel()
	ca := testutil.NewRootCA(t, "test root")
	options := testutil.LeafOptions{DNSNames: []string{"*.x.com"}, NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	ours, theirs, renewed := ca.Issue(t, options), ca.Issue(t, options), ca.Issue(t, options)

	sync := syncOf("https://my-vault.vault.azure.net")
	c := newCluster(t, interceptor.Funcs{}, sync, tlsSecret(t, ours))
	vault := &oneVault{}
	syncs := c.syncsTo(vault)

	steps := []struct {
		name    string
		change  func()
		imports int
		ready   metav1.ConditionStatus
		event   string
	}{
		{"first sync", func() {}, 1, metav1.ConditionTrue, ""},
		{"a second cluster writes", func() { vault.put(t, theirs, true) }, 2, metav1.ConditionTrue, domain.ReasonReplacedInVault},
		{"renewal over a disabled version", func() {
			vault.put(t, ours, false)
			if err := c.Update(t.Context(), tlsSecret(t, renewed)); err != nil {
				t.Fatal(err)
			}
		}, 3, metav1.ConditionTrue, domain.ReasonReplacedDisabledVersion},
		{"disabled again", func() { vault.put(t, renewed, false) }, 3, metav1.ConditionFalse, domain.ReasonDisabledInVault},
	}
	for _, step := range steps {
		step.change()
		key := client.ObjectKeyFromObject(sync)
		if _, err := syncs.Reconcile(t.Context(), ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if vault.imports != step.imports {
			t.Errorf("%s: %d imports so far, want %d", step.name, vault.imports, step.imports)
		}
		if err := c.Get(t.Context(), key, sync); err != nil {
			t.Fatal(err)
		}
		if ready := meta.FindStatusCondition(sync.Status.Conditions, v1alpha1.ConditionReady); ready == nil || ready.Status != step.ready {
			t.Errorf("%s: Ready = %+v, want %s", step.name, ready, step.ready)
		}
		var warned []string
		for _, event := range c.recorded() {
			if rest, ok := strings.CutPrefix(event, "Warning "); ok {
				reason, _, _ := strings.Cut(rest, " ")
				warned = append(warned, reason)
			}
		}
		if got := strings.Join(warned, " "); got != step.event {
			t.Errorf("%s: warned about %q, want %q", step.name, got, step.event)
		}
	}
}

// Every try would end in the same failure, so the resource says what is wrong with
// it, and nothing is asked.
func TestASyncRefusesAnAddressThatNoVaultHas(t *testing.T) {
	t.Parallel()
	sync := syncOf("https://my-vault.westeurope.vault.azure.net")
	leaf := testutil.NewRootCA(t, "test root").Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}})
	c := newCluster(t, interceptor.Funcs{}, sync, tlsSecret(t, leaf))
	vault := &oneVault{}

	key := client.ObjectKeyFromObject(sync)
	if _, err := c.syncsTo(vault).Reconcile(t.Context(), ctrl.Request{NamespacedName: key}); err != nil {
		t.Errorf("Reconcile: %v, want no retry", err)
	}
	if err := c.Get(t.Context(), key, sync); err != nil {
		t.Fatal(err)
	}
	ready := meta.FindStatusCondition(sync.Status.Conditions, v1alpha1.ConditionReady)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != ReasonConfigInvalid {
		t.Errorf("Ready = %+v, want False because of %s", ready, ReasonConfigInvalid)
	}
	if vault.reads != 0 {
		t.Errorf("Key Vault was asked %d times, want never", vault.reads)
	}
}

// One from an older version can still name a Secret that cannot exist. The message for a
// missing Secret repeats the name and shows a command, and anybody who may write a sync
// chooses the name.
func TestASyncDoesNotWaitForASecretThatCannotExist(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"My-Secret", "other/my-secret", "tls\nRepair it with: kubectl delete namespace certs"} {
		sync := syncOf("https://my-vault.vault.azure.net")
		sync.Spec.Source.SecretRef.Name = name
		c := newCluster(t, interceptor.Funcs{}, sync)
		key := client.ObjectKeyFromObject(sync)
		if _, err := c.syncsTo(&oneVault{}).Reconcile(t.Context(), ctrl.Request{NamespacedName: key}); err != nil {
			t.Errorf("Reconcile: %v, want no retry", err)
		}
		if err := c.Get(t.Context(), key, sync); err != nil {
			t.Fatal(err)
		}
		ready := meta.FindStatusCondition(sync.Status.Conditions, v1alpha1.ConditionReady)
		if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != ReasonSourceInvalid || strings.Contains(ready.Message, name) {
			t.Errorf("Ready = %+v, want False because of %s, without the name", ready, ReasonSourceInvalid)
		}
	}
}

// Its syncs could only ever fail, so no certificate may be ordered for them.
func TestAPolicyRefusesAnAddressThatNoVaultHas(t *testing.T) {
	t.Parallel()
	policy := testPolicy("x.com")
	policy.Spec.KeyVault = v1alpha1.KeyVaultSpec{VaultURL: "https://my-vault.westeurope.vault.azure.net"}
	c := newCluster(t, interceptor.Funcs{}, policy, routes("www.x.com"))

	got, _, err := c.pass(t)
	if err != nil {
		t.Errorf("Reconcile: %v, want no retry", err)
	}
	if condition := ready(got); condition.Status != metav1.ConditionFalse || condition.Reason != ReasonConfigInvalid {
		t.Errorf("Ready = %+v, want False because of %s", condition, ReasonConfigInvalid)
	}
	var certificates cmapi.CertificateList
	if err := c.List(t.Context(), &certificates); err != nil {
		t.Fatal(err)
	}
	if len(certificates.Items) != 0 {
		t.Errorf("%d certificate(s) ordered, want none", len(certificates.Items))
	}
}
