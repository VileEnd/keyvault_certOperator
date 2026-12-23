package controller_test

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

func TestSyncControllerImportsOnceAndThenLeavesKeyVaultAlone(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const namespace = "sync-steady-state"
	const certName = "wildcard-steady-com"

	if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}

	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")
	leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.steady.com", "steady.com"}})

	secret := newTLSSecret(t, namespace, "steady-tls", leaf)
	if err := k8sClient.Create(ctx, secret); err != nil {
		t.Fatalf("creating secret: %v", err)
	}

	sync := &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Name: "steady", Namespace: namespace},
		Spec: v1alpha1.KeyVaultCertificateSyncSpec{
			Source:   v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "steady-tls"}},
			KeyVault: v1alpha1.KeyVaultSpec{Name: "my-vault", CertificateName: certName},
		},
	}
	if err := k8sClient.Create(ctx, sync); err != nil {
		t.Fatalf("creating sync: %v", err)
	}

	key := client.ObjectKeyFromObject(sync)
	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, key, &got); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionReady) {
			return fmt.Errorf("not ready yet: %+v", got.Status.Conditions)
		}
		// Application Gateway must be pointed at a versionless URI, or automatic
		// rotation never happens.
		want := "https://my-vault.vault.azure.net/secrets/" + certName
		if got.Status.SecretIdentifier != want {
			return fmt.Errorf("secret identifier = %q, want %q", got.Status.SecretIdentifier, want)
		}
		if got.Status.LastSyncedThumbprint == "" {
			return fmt.Errorf("thumbprint not recorded")
		}
		return nil
	})

	if count := testVault.importCount(certName); count != 1 {
		t.Fatalf("imports = %d after the first sync, want 1", count)
	}

	// The steady state is the point. Every import mints a permanent Key Vault
	// version and is a candidate Application Gateway rotation, so a running
	// operator over an unchanged certificate must issue none at all -- including
	// across the Secret updates that a busy cluster produces.
	for i := range 3 {
		// The controller writes status concurrently, so a plain update races it.
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var current v1alpha1.KeyVaultCertificateSync
			if err := k8sClient.Get(ctx, key, &current); err != nil {
				return err
			}
			if current.Annotations == nil {
				current.Annotations = map[string]string{}
			}
			current.Annotations["test.certsync/nudge"] = fmt.Sprint(i)
			return k8sClient.Update(ctx, &current)
		}); err != nil {
			t.Fatalf("nudging sync: %v", err)
		}
	}

	consistently(t, 3*time.Second, func() error {
		if count := testVault.importCount(certName); count != 1 {
			return fmt.Errorf("imports = %d, want it to stay at 1", count)
		}
		// One read, for the one pass the create asked for. The controller's own
		// status writes come back as update events, and acting on them means a Key
		// Vault read per write -- each of which stamps a new timestamp and so
		// triggers the next.
		if count := testVault.readCount(certName); count != 1 {
			return fmt.Errorf("Key Vault reads = %d, want 1: the controller is waking itself", count)
		}
		return nil
	})
}

func TestSyncControllerImportsAgainWhenTheCertificateIsRenewed(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const namespace = "sync-renewal"
	const certName = "wildcard-renewal-com"

	if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}

	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")
	original := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.renewal.com"}})

	secret := newTLSSecret(t, namespace, "renewal-tls", original)
	if err := k8sClient.Create(ctx, secret); err != nil {
		t.Fatalf("creating secret: %v", err)
	}

	sync := &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Name: "renewal", Namespace: namespace},
		Spec: v1alpha1.KeyVaultCertificateSyncSpec{
			Source:   v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "renewal-tls"}},
			KeyVault: v1alpha1.KeyVaultSpec{Name: "my-vault", CertificateName: certName},
		},
	}
	if err := k8sClient.Create(ctx, sync); err != nil {
		t.Fatalf("creating sync: %v", err)
	}

	eventually(t, 30*time.Second, func() error {
		if count := testVault.importCount(certName); count != 1 {
			return fmt.Errorf("imports = %d, want 1", count)
		}
		return nil
	})

	// cert-manager renews by rewriting the same Secret. The field index on the
	// referenced Secret name is what turns that write into a reconcile within
	// seconds rather than at the next hourly resync.
	renewed := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.renewal.com"}})
	var current corev1.Secret
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "renewal-tls"}, &current); err != nil {
		t.Fatalf("re-reading secret: %v", err)
	}
	current.Data["tls.crt"] = renewed.CertPEM(t)
	current.Data["tls.key"] = renewed.KeyPEM(t, testutil.PKCS8)
	if err := k8sClient.Update(ctx, &current); err != nil {
		t.Fatalf("updating secret: %v", err)
	}

	eventually(t, 30*time.Second, func() error {
		if count := testVault.importCount(certName); count != 2 {
			return fmt.Errorf("imports = %d, want 2 after renewal", count)
		}
		return nil
	})
}

func TestSyncControllerReportsAnInvalidSourceWithoutRetryingForever(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const namespace = "sync-invalid"

	if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}

	root := testutil.NewRootCA(t, "test root")
	now := time.Now()
	expired := root.Issue(t, testutil.LeafOptions{
		DNSNames:  []string{"*.expired.com"},
		NotBefore: now.Add(-48 * time.Hour),
		NotAfter:  now.Add(-time.Hour),
	})

	if err := k8sClient.Create(ctx, newTLSSecret(t, namespace, "expired-tls", expired)); err != nil {
		t.Fatalf("creating secret: %v", err)
	}

	sync := &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Name: "expired", Namespace: namespace},
		Spec: v1alpha1.KeyVaultCertificateSyncSpec{
			Source:   v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "expired-tls"}},
			KeyVault: v1alpha1.KeyVaultSpec{Name: "my-vault", CertificateName: "wildcard-expired-com"},
		},
	}
	if err := k8sClient.Create(ctx, sync); err != nil {
		t.Fatalf("creating sync: %v", err)
	}

	// Key Vault rejects expired certificates with an opaque 400, so this is
	// caught locally and surfaced as a condition a user can act on.
	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(sync), &got); err != nil {
			return err
		}
		condition := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
		if condition == nil || condition.Status != metav1.ConditionFalse {
			return fmt.Errorf("Ready condition = %+v, want False", condition)
		}
		if condition.Reason != "CertificateExpired" {
			return fmt.Errorf("reason = %q, want CertificateExpired", condition.Reason)
		}
		return nil
	})

	if count := testVault.importCount("wildcard-expired-com"); count != 0 {
		t.Errorf("imports = %d, want 0 -- an expired certificate must never reach Azure", count)
	}
}

func TestSyncControllerWaitsForACertificateThatDoesNotExistYet(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const namespace = "sync-pending"
	const certName = "wildcard-pending-com"

	if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}

	// A policy creates the sync resource alongside the cert-manager Certificate,
	// so this ordering is the normal case rather than an edge case: the sync
	// necessarily exists before cert-manager has issued anything.
	sync := &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Name: "pending", Namespace: namespace},
		Spec: v1alpha1.KeyVaultCertificateSyncSpec{
			Source:   v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "pending-tls"}},
			KeyVault: v1alpha1.KeyVaultSpec{Name: "my-vault", CertificateName: certName},
		},
	}
	if err := k8sClient.Create(ctx, sync); err != nil {
		t.Fatalf("creating sync: %v", err)
	}

	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(sync), &got); err != nil {
			return err
		}
		condition := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
		if condition == nil || condition.Status != metav1.ConditionFalse {
			return fmt.Errorf("Ready = %+v, want False", condition)
		}
		// Reported as "waiting", not as a failure, so a normal startup ordering
		// does not look like a broken operator.
		if condition.Reason != "SourceNotFound" {
			return fmt.Errorf("reason = %q, want SourceNotFound", condition.Reason)
		}
		return nil
	})

	// The Secret watch must pick it up as soon as cert-manager writes it.
	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.pending.com"}})
	if err := k8sClient.Create(ctx, newTLSSecret(t, namespace, "pending-tls", leaf)); err != nil {
		t.Fatalf("creating secret: %v", err)
	}

	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(sync), &got); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionReady) {
			return fmt.Errorf("not ready: %+v", got.Status.Conditions)
		}
		return nil
	})

	if count := testVault.importCount(certName); count != 1 {
		t.Errorf("imports = %d, want 1", count)
	}
}

func TestSyncControllerDeletionLeavesTheKeyVaultCertificateAlone(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const namespace = "sync-deletion"
	const certName = "wildcard-deletion-com"

	if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}

	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.deletion.com"}})
	if err := k8sClient.Create(ctx, newTLSSecret(t, namespace, "deletion-tls", leaf)); err != nil {
		t.Fatalf("creating secret: %v", err)
	}

	sync := &v1alpha1.KeyVaultCertificateSync{
		// Versions before 0.2.0 set the finalizer.
		ObjectMeta: metav1.ObjectMeta{Name: "deletion", Namespace: namespace, Finalizers: []string{v1alpha1.FinalizerName}},
		Spec: v1alpha1.KeyVaultCertificateSyncSpec{
			Source:   v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "deletion-tls"}},
			KeyVault: v1alpha1.KeyVaultSpec{Name: "my-vault", CertificateName: certName},
		},
	}
	if err := k8sClient.Create(ctx, sync); err != nil {
		t.Fatalf("creating sync: %v", err)
	}

	key := client.ObjectKeyFromObject(sync)
	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, key, &got); err != nil {
			return err
		}
		// A finalizer would hold up the deletion, and that of the namespace,
		// while the operator is not running.
		if len(got.Finalizers) != 0 {
			return fmt.Errorf("finalizers = %v, want none", got.Finalizers)
		}
		if !meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionReady) {
			return fmt.Errorf("not ready: %+v", got.Status.Conditions)
		}
		return nil
	})

	if !testVault.exists(certName) {
		t.Fatal("precondition failed: the certificate should be in the vault")
	}

	if err := k8sClient.Delete(ctx, sync); err != nil {
		t.Fatalf("deleting sync: %v", err)
	}

	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		err := k8sClient.Get(ctx, key, &got)
		if err == nil {
			return fmt.Errorf("still present with finalizers %v", got.Finalizers)
		}
		if !apierrors.IsNotFound(err) {
			return err
		}
		return nil
	})

	// And Key Vault must be untouched. Application Gateway may still be serving
	// this certificate; deleting it would disable the listener.
	if !testVault.exists(certName) {
		t.Error("the Key Vault certificate was removed on deletion; it must be left in place")
	}
}

// The field used to be a duration in Go, so a value that is none could not be
// decoded. That stopped the informer, and with it every sync in the cluster.
func TestSyncControllerSurvivesAnIntervalItCannotRead(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const namespace = "sync-interval"

	if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}
	root := testutil.NewRootCA(t, "test root")

	for _, tc := range []struct{ name, interval string }{{"typo", "1d"}, {"bystander", "2h"}} {
		leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{tc.name + ".interval.com"}})
		if err := k8sClient.Create(ctx, newTLSSecret(t, namespace, tc.name+"-tls", leaf)); err != nil {
			t.Fatalf("creating secret: %v", err)
		}
		sync := &v1alpha1.KeyVaultCertificateSync{
			ObjectMeta: metav1.ObjectMeta{Name: tc.name, Namespace: namespace},
			Spec: v1alpha1.KeyVaultCertificateSyncSpec{
				Source:     v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: tc.name + "-tls"}},
				KeyVault:   v1alpha1.KeyVaultSpec{Name: "my-vault"},
				SyncPolicy: &v1alpha1.SyncPolicySpec{ResyncInterval: tc.interval},
			},
		}
		if err := k8sClient.Create(ctx, sync); err != nil {
			t.Fatalf("creating sync: %v", err)
		}
		eventually(t, 30*time.Second, func() error {
			var got v1alpha1.KeyVaultCertificateSync
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(sync), &got); err != nil {
				return err
			}
			if !meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionReady) {
				return fmt.Errorf("%s is not ready: %+v", tc.name, got.Status.Conditions)
			}
			return nil
		})
	}
}

// The API server takes "z" for "Z" in a time, and Go does not. One such time would stop
// the informer as well.
func TestATimeThatTheOperatorCannotReadIsRefused(t *testing.T) {
	requireEnvtest(t)
	sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "unreadable-time"}}
	sync.Spec.Source.SecretRef.Name, sync.Spec.KeyVault.Name = "none", "my-vault"
	if err := k8sClient.Create(t.Context(), sync); err != nil {
		t.Fatalf("creating sync: %v", err)
	}
	for _, status := range []string{
		`{"notAfter":"2026-12-23T10:00:00z"}`,
		`{"lastSyncTime":"2026-12-23t10:00:00Z"}`,
		`{"conditions":[{"type":"Ready","status":"True","reason":"A","message":"","lastTransitionTime":"2026-12-23T10:00:00z"}]}`,
	} {
		patch := client.RawPatch(types.MergePatchType, []byte(`{"status":`+status+`}`))
		if err := k8sClient.Status().Patch(t.Context(), sync.DeepCopy(), patch); !apierrors.IsInvalid(err) {
			t.Errorf("%s: %v, want it refused", status, err)
		}
	}
}

// A sync would wait for ever for a Secret that cannot exist, so the API server refuses it
// at once. But an upgrade has to leave alone what is there already, also if no operator
// has ever looked at it.
func TestAnImpossibleSecretNameIsRefusedOnlyInANewSync(t *testing.T) {
	requireEnvtest(t)
	content, err := os.ReadFile("../../config/crd/bases/certsync.vileend.io_keyvaultcertificatesyncs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// A copy in another group, because the other tests need theirs as it is.
	crd := &unstructured.Unstructured{}
	copied := strings.ReplaceAll(string(content), "certsync.vileend.io", "upgrade.vileend.io")
	if err := yaml.Unmarshal([]byte(copied), &crd.Object); err != nil {
		t.Fatal(err)
	}
	rules, err := json.Marshal(map[string]any{"spec": crd.Object["spec"]})
	if err != nil {
		t.Fatal(err)
	}
	dropRules(crd.Object)
	if err := k8sClient.Create(t.Context(), crd); err != nil {
		t.Fatal(err)
	}
	naming := func(sync, secret string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "upgrade.vileend.io/v1alpha1", "kind": "KeyVaultCertificateSync",
			"metadata": map[string]any{"namespace": "default", "name": sync},
			"spec": map[string]any{
				"source": map[string]any{"secretRef": map[string]any{"name": secret}}, "keyVault": map[string]any{"name": "my-vault"},
			},
		}}
	}
	existing := naming("existing", "My_Secret")
	eventually(t, 10*time.Second, func() error { return k8sClient.Create(t.Context(), existing) })

	if err := k8sClient.Patch(t.Context(), crd, client.RawPatch(types.MergePatchType, rules)); err != nil {
		t.Fatal(err)
	}
	refused := func(name string) error {
		err := k8sClient.Create(t.Context(), naming("new", name), client.DryRunAll)
		if reason := apierrors.ReasonForError(err); reason != metav1.StatusReasonInvalid {
			return fmt.Errorf("a new sync that names %.30s: %q, want %q", name, reason, metav1.StatusReasonInvalid)
		}
		return nil
	}
	eventually(t, 10*time.Second, func() error { return refused("My_Secret") })
	for _, name := range []string{"My-Secret", "other-namespace/my-secret", "-tls", "tls.", "my..secret", strings.Repeat("a", 254)} {
		if err := refused(name); err != nil {
			t.Error(err)
		}
	}
	for _, name := range []string{"x", "my-secret.x.com-tls", "0", strings.Repeat("a", 253)} {
		if err := k8sClient.Create(t.Context(), naming("new", name), client.DryRunAll); err != nil {
			t.Errorf("%.30s: %v", name, err)
		}
	}

	existing.SetLabels(map[string]string{"team": "shop"})
	if err := k8sClient.Update(t.Context(), existing); err != nil {
		t.Errorf("a label for the existing sync: %v", err)
	}
	for name, allowed := range map[string]bool{"my_secret": false, "my-secret": true} {
		sync := naming("existing", name)
		sync.SetResourceVersion(existing.GetResourceVersion())
		if err := k8sClient.Update(t.Context(), sync, client.DryRunAll); apierrors.IsInvalid(err) == allowed {
			t.Errorf("%s for the existing sync: %v", name, err)
		}
	}
}

// dropRules removes all rules from a schema, as if an older version had made it.
func dropRules(schema any) {
	switch schema := schema.(type) {
	case map[string]any:
		delete(schema, "x-kubernetes-validations")
		for _, part := range schema {
			dropRules(part)
		}
	case []any:
		for _, part := range schema {
			dropRules(part)
		}
	}
}

// A vault outside the allowlist has to fail immediately as configuration.
// Azure would refuse the write anyway, but that arrives as a 403 the controller
// classifies as retryable -- so it would back off forever against something
// that can never succeed, having first opened a connection to a host chosen by
// whoever wrote the resource.
func TestSyncControllerRefusesAVaultOutsideTheAllowlist(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const namespace = "sync-disallowed-vault"

	if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}

	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.elsewhere.com"}})
	if err := k8sClient.Create(ctx, newTLSSecret(t, namespace, "elsewhere-tls", leaf)); err != nil {
		t.Fatalf("creating secret: %v", err)
	}

	sync := &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Name: "elsewhere", Namespace: namespace},
		Spec: v1alpha1.KeyVaultCertificateSyncSpec{
			Source: v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "elsewhere-tls"}},
			KeyVault: v1alpha1.KeyVaultSpec{
				Name:            "someone-elses-vault",
				CertificateName: "wildcard-elsewhere-com",
			},
		},
	}
	if err := k8sClient.Create(ctx, sync); err != nil {
		t.Fatalf("creating sync: %v", err)
	}

	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(sync), &got); err != nil {
			return err
		}
		condition := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
		if condition == nil || condition.Status != metav1.ConditionFalse {
			return fmt.Errorf("Ready condition = %+v, want False", condition)
		}
		if condition.Reason != "ConfigInvalid" {
			return fmt.Errorf("reason = %q, want ConfigInvalid -- a disallowed vault is configuration, not a transient fault", condition.Reason)
		}
		return nil
	})

	if count := testVault.importCount("wildcard-elsewhere-com"); count != 0 {
		t.Errorf("imports = %d, want 0 -- a disallowed vault must never be written to", count)
	}
}

// Nothing in the sync path inspects for a wildcard, but every other test in
// this package uses one -- so the plain case was correct by construction and
// never actually exercised. This closes that: no "*" anywhere.
func TestSyncControllerSyncsACertificateWithNoWildcardAtAll(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const namespace = "sync-plain"

	if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}

	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{
		DNSNames: []string{"api.plain.com", "www.plain.com"},
	})
	if err := k8sClient.Create(ctx, newTLSSecret(t, namespace, "plain-tls", leaf)); err != nil {
		t.Fatalf("creating secret: %v", err)
	}

	sync := &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: namespace},
		Spec: v1alpha1.KeyVaultCertificateSyncSpec{
			Source:   v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "plain-tls"}},
			KeyVault: v1alpha1.KeyVaultSpec{Name: "my-vault"},
		},
	}
	if err := k8sClient.Create(ctx, sync); err != nil {
		t.Fatalf("creating sync: %v", err)
	}

	// The Key Vault name is derived from the SANs, and for a plain certificate
	// that derivation has no "wildcard-" prefix to add.
	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(sync), &got); err != nil {
			return err
		}
		condition := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
		if condition == nil || condition.Status != metav1.ConditionTrue {
			return fmt.Errorf("Ready condition = %+v, want True", condition)
		}
		if got.Status.CertificateName != "api-plain-com" {
			return fmt.Errorf("certificateName = %q, want %q", got.Status.CertificateName, "api-plain-com")
		}
		return nil
	})

	if count := testVault.importCount("api-plain-com"); count != 1 {
		t.Errorf("imports = %d, want 1", count)
	}
}

// The certificate name is free text on the resource, and a listener serves
// whatever is stored under the name it was given. A second sync naming a
// certificate that is already synced from somewhere else must not replace it.
func TestSyncControllerRefusesToReplaceAnotherSyncsCertificate(t *testing.T) {
	requireEnvtest(t)
	ctx := t.Context()
	const certName = "wildcard-shared-com"

	root := testutil.NewRootCA(t, "test root")
	create := func(namespace string) *v1alpha1.KeyVaultCertificateSync {
		t.Helper()
		if err := k8sClient.Create(ctx, newNamespace(namespace)); err != nil {
			t.Fatalf("creating namespace: %v", err)
		}
		leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.shared.com"}})
		if err := k8sClient.Create(ctx, newTLSSecret(t, namespace, "shared-tls", leaf)); err != nil {
			t.Fatalf("creating secret: %v", err)
		}
		sync := &v1alpha1.KeyVaultCertificateSync{
			ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: namespace},
			Spec: v1alpha1.KeyVaultCertificateSyncSpec{
				Source:   v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "shared-tls"}},
				KeyVault: v1alpha1.KeyVaultSpec{Name: "my-vault", CertificateName: certName},
			},
		}
		if err := k8sClient.Create(ctx, sync); err != nil {
			t.Fatalf("creating sync: %v", err)
		}
		return sync
	}

	owner := create("ownership-owner")
	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(owner), &got); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionReady) {
			return fmt.Errorf("owner not ready yet: %+v", got.Status.Conditions)
		}
		return nil
	})

	intruder := create("ownership-intruder")
	eventually(t, 30*time.Second, func() error {
		var got v1alpha1.KeyVaultCertificateSync
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(intruder), &got); err != nil {
			return err
		}
		condition := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
		if condition == nil || condition.Reason != "VaultCertificateNotOwned" {
			return fmt.Errorf("Ready condition = %+v, want reason VaultCertificateNotOwned", condition)
		}
		return nil
	})

	if count := testVault.importCount(certName); count != 1 {
		t.Errorf("imports = %d, want 1 -- the second sync must not have written", count)
	}
}
