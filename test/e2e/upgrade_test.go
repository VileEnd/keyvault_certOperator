//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

var (
	upgradePolicies = []string{"e2e-upgrade-gateway", "e2e-upgrade-prune", "e2e-upgrade-names"}
	// Written by hand, and then what each policy generates. Nothing needs the wildcard
	// of the last zone, so that certificate is named after a hostname.
	upgradeSyncs = []string{
		"upgrade", "wildcard-upgrade-gateway-example", "wildcard-upgrade-prune-example", "wildcard-b-upgrade-names-example",
	}
)

// An upgrade is only a version bump: the new program takes over what the
// released one left behind and leaves it as it is. Anything else is expensive.
// A changed Certificate may be issued again, an import adds a version to the
// vault that can never be deleted, and a new name takes the certificate away
// from the listener that uses it.
//
// Some things do change, see upgraded.
//
// Both programs run with the CRDs and the ClusterRole of this checkout. An
// upgrade installs those first, and a cluster that pins the old image keeps it
// running with them.
func TestUpgradeChangesNothing(t *testing.T) {
	dir, set := os.LookupEnv("E2E_RELEASED_DIR")
	if !set {
		t.Skip(`E2E_RELEASED_DIR is unset; E2E_UPGRADE_FROM="v0.1.3" test/e2e/run.sh downloads that release and sets it`)
	}
	versions, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading E2E_RELEASED_DIR: %v", err)
	}
	if len(versions) == 0 {
		t.Fatalf("E2E_RELEASED_DIR=%s holds no <version>/manager", dir)
	}
	for _, version := range versions {
		passed := t.Run(version.Name(), func(t *testing.T) {
			// With nothing but skipped subtests, this test would still pass.
			defer func() {
				if t.Skipped() {
					t.Error("skipped, although E2E_RELEASED_DIR is set")
				}
			}()
			testUpgradeFrom(t, filepath.Join(dir, version.Name(), "manager"))
		})
		if !passed {
			// It left its objects behind, and the next version would find them.
			t.Fatalf("stopping after the upgrade from %s", version.Name())
		}
	}
}

func testUpgradeFrom(t *testing.T, released string) {
	h := newHarness(t)
	ctx := t.Context()
	// By default, a program also takes over a certificate whose tags it does not know.
	const strict = "--vault-ownership=strict"
	stopReleased := h.startOperator(t, released, strict)
	// Deferred, because t.Context() is cancelled before a t.Cleanup runs.
	defer h.removeUpgradeObjects(t)

	ca := testutil.NewRootCA(t, "upgrade root").Intermediate(t, "upgrade intermediate")
	options := testutil.LeafOptions{DNSNames: []string{"*.upgrade.example"}}
	h.mustCreate(t, tlsSecret(t, "upgrade-tls", ca.Issue(t, options)))
	h.mustCreate(t, &v1alpha1.KeyVaultCertificateSync{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade", Namespace: certNamespace},
		Spec: v1alpha1.KeyVaultCertificateSyncSpec{
			Source:   v1alpha1.CertificateSourceSpec{SecretRef: v1alpha1.LocalSecretReference{Name: "upgrade-tls"}},
			KeyVault: v1alpha1.KeyVaultSpec{VaultURL: h.vault.URL(), CertificateName: "upgrade"},
		},
	})

	// The hostname of the first policy exists only on the Gateway.
	wildcard := gatewayv1.Hostname("*.upgrade-gateway.example")
	h.mustCreate(t, &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade", Namespace: appNamespace},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "envoy-gateway",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &wildcard},
			},
		},
	})
	h.mustCreate(t, &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade", Namespace: appNamespace},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: "upgrade"}},
			},
		},
	})
	h.mustCreatePolicy(t, h.upgradePolicy("gateway"))

	zone := h.upgradePolicy("prune")
	zone.Spec.IssueZoneWildcards = true
	h.mustCreatePolicy(t, zone)

	// The third one has hostnames that change later.
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-names", Namespace: appNamespace},
		Spec:       gatewayv1.HTTPRouteSpec{Hostnames: []gatewayv1.Hostname{"app.b.upgrade-names.example"}},
	}
	h.mustCreate(t, route)
	h.mustCreatePolicy(t, h.upgradePolicy("names"))

	for i, dnsName := range []string{"*.upgrade-gateway.example", "*.upgrade-prune.example", "*.b.upgrade-names.example"} {
		h.issue(t, ca, upgradeSyncs[i+1], dnsName)
	}
	eventually(t, 3*time.Minute, func() error { return h.lookedAt(ctx, time.Time{}) })
	h.settle(t)

	stopReleased()
	before := h.snapshot(t)
	restart := nextSecond()
	stopNew := h.startOperator(t, operatorBinary(t), strict)

	// Without this, "nothing changed" could also mean that nothing happened yet.
	// It does not end the test, because the comparison shows the reason.
	if err := poll(time.Minute, func() error { return h.lookedAt(ctx, restart) }); err != nil {
		t.Errorf("the new program is not done with every object: %v", err)
	}
	// cert-manager may still be busy with the Secrets.
	upgraded := before.upgraded()
	_ = poll(30*time.Second, func() error {
		if differences := upgraded.diff(h.snapshot(t)); len(differences) > 0 {
			return errors.New(differences[0])
		}
		return nil
	})
	// One change can cause the next: a new spec, a new certificate, an import.
	time.Sleep(3 * time.Second)
	for _, difference := range upgraded.diff(h.snapshot(t)) {
		t.Error(difference)
	}
	if t.Failed() {
		return
	}

	// The new program has to accept the tags that the released one has written.
	want := h.vault.ImportCount("upgrade") + 1
	if err := h.client.Update(ctx, tlsSecret(t, "upgrade-tls", ca.Issue(t, options))); err != nil {
		t.Fatalf("renewing the certificate: %v", err)
	}
	importedOnce := func() error {
		if n := h.vault.ImportCount("upgrade"); n != want {
			return fmt.Errorf("imports = %d, want %d after the renewal", n, want)
		}
		return nil
	}
	eventually(t, time.Minute, importedOnce)
	consistently(t, 3*time.Second, importedOnce)
	if err := h.lookedAt(ctx, restart); err != nil {
		t.Errorf("after the renewal: %v", err)
	}

	// A listener refers to its certificate by name. This hostname comes first in the
	// alphabet, and that was enough for another name before 0.4.0.
	listener := upgradeSyncs[3]
	mustRetry(t, func() error {
		if err := h.client.Get(ctx, client.ObjectKeyFromObject(route), route); err != nil {
			return err
		}
		route.Spec.Hostnames = []gatewayv1.Hostname{"app.a.upgrade-names.example", "app.b.upgrade-names.example"}
		return h.client.Update(ctx, route)
	})
	names := []string{"*.a.upgrade-names.example", "*.b.upgrade-names.example"}
	h.issue(t, ca, listener, names...)
	eventually(t, 2*time.Minute, func() error {
		if served := h.served(listener); !slices.Equal(served, names) {
			return fmt.Errorf("the listener serves %v, want %v", served, names)
		}
		return nil
	})

	// The way back, with what the changelog says to do before it. The released program
	// may ask for certificates under names of its own, but this one has to stay and be
	// renewed as long as a listener may use it.
	for _, name := range upgradePolicies {
		mustRetry(t, func() error {
			var policy v1alpha1.WildcardCertificatePolicy
			if err := h.client.Get(ctx, client.ObjectKey{Name: name}, &policy); err != nil {
				return err
			}
			policy.Spec.OrphanPolicy = v1alpha1.OrphanRetain
			return h.client.Update(ctx, &policy)
		})
	}
	stopNew()
	restart = nextSecond()
	h.startOperator(t, released, strict)
	eventually(t, time.Minute, func() error { return h.lookedAt(ctx, restart) })
	want = h.vault.ImportCount(listener) + 1
	h.renew(t, ca, listener)
	eventually(t, 2*time.Minute, func() error {
		if n := h.vault.ImportCount(listener); n < want {
			return fmt.Errorf("imports = %d, want %d: %s does not renew the certificate of the listener", n, want, released)
		}
		return nil
	})
}

// nextSecond waits for a new second and returns it. Times in status are whole
// seconds, so those of the program that starts next cannot be mistaken for those of
// the one before.
func nextSecond() time.Time {
	next := time.Now().Truncate(time.Second).Add(time.Second)
	time.Sleep(time.Until(next))
	return next
}

func (h *harness) upgradePolicy(name string) *v1alpha1.WildcardCertificatePolicy {
	return &v1alpha1.WildcardCertificatePolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "e2e-upgrade-" + name},
		Spec: v1alpha1.WildcardCertificatePolicySpec{
			Zones:                []string{"upgrade-" + name + ".example"},
			Grouping:             v1alpha1.GroupingPerZone,
			IssuerRef:            v1alpha1.IssuerReference{Name: "e2e-ca-issuer", Kind: "ClusterIssuer", Group: "cert-manager.io"},
			CertificateNamespace: certNamespace,
			// A certificate that a program no longer plans is gone, and that shows.
			OrphanPolicy: v1alpha1.OrphanPrune,
			KeyVault:     v1alpha1.KeyVaultSpec{VaultURL: h.vault.URL()},
		},
	}
}

// issue waits until a policy asks for a certificate with these names. Where no
// cert-manager is running, it also writes the Secret.
func (h *harness) issue(t *testing.T, ca *testutil.Authority, name string, dnsNames ...string) {
	t.Helper()
	eventually(t, 90*time.Second, func() error {
		var cert cmapi.Certificate
		if err := h.client.Get(t.Context(), client.ObjectKey{Namespace: certNamespace, Name: name}, &cert); err != nil {
			return err
		}
		if !slices.Equal(cert.Spec.DNSNames, dnsNames) {
			return fmt.Errorf("Certificate %s asks for %v, want %v", name, cert.Spec.DNSNames, dnsNames)
		}
		return nil
	})
	if !certManagerRuns() {
		h.renew(t, ca, name)
	}
}

// renew has a certificate issued again before its time, as "cmctl renew" does.
// Where no cert-manager is running, it writes the Secret instead.
func (h *harness) renew(t *testing.T, ca *testutil.Authority, name string) {
	t.Helper()
	mustRetry(t, func() error {
		var cert cmapi.Certificate
		if err := h.client.Get(t.Context(), client.ObjectKey{Namespace: certNamespace, Name: name}, &cert); err != nil {
			return err
		}
		if certManagerRuns() {
			cert.Status.Conditions = append(slices.DeleteFunc(cert.Status.Conditions, func(c cmapi.CertificateCondition) bool {
				return c.Type == cmapi.CertificateConditionIssuing
			}), cmapi.CertificateCondition{
				Type: cmapi.CertificateConditionIssuing, Status: cmmeta.ConditionTrue, ObservedGeneration: cert.Generation,
				Reason: "ManuallyTriggered", Message: "renewed by the end-to-end suite", LastTransitionTime: new(metav1.Now()),
			})
			return h.client.Status().Update(t.Context(), &cert)
		}
		secret := tlsSecret(t, cert.Spec.SecretName, ca.Issue(t, testutil.LeafOptions{DNSNames: cert.Spec.DNSNames}))
		secret.Labels = cert.Spec.SecretTemplate.Labels
		err := h.client.Create(t.Context(), secret)
		if apierrors.IsAlreadyExists(err) {
			err = h.client.Update(t.Context(), secret)
		}
		return err
	})
}

// served returns the names on the newest version of a certificate in Key Vault.
func (h *harness) served(name string) []string {
	for _, imported := range slices.Backward(h.vault.Imports()) {
		if imported.Name == name {
			return slices.Sorted(slices.Values(imported.Leaf.DNSNames))
		}
	}
	return nil
}

func certManagerRuns() bool { return os.Getenv("E2E_CERT_MANAGER") == "1" }

// lookedAt returns an error unless every policy and sync is Ready and was last
// dealt with at the given time or later.
func (h *harness) lookedAt(ctx context.Context, since time.Time) error {
	for _, name := range upgradePolicies {
		var policy v1alpha1.WildcardCertificatePolicy
		if err := h.client.Get(ctx, client.ObjectKey{Name: name}, &policy); err != nil {
			return err
		}
		if err := readySince(since, policy.Status.LastDiscoveryTime, policy.Status.Conditions); err != nil {
			return fmt.Errorf("policy %s: %w", name, err)
		}
	}
	for _, name := range upgradeSyncs {
		var sync v1alpha1.KeyVaultCertificateSync
		if err := h.client.Get(ctx, client.ObjectKey{Namespace: certNamespace, Name: name}, &sync); err != nil {
			return err
		}
		if err := readySince(since, sync.Status.LastSyncTime, sync.Status.Conditions); err != nil {
			return fmt.Errorf("sync %s: %w", name, err)
		}
	}
	return nil
}

func readySince(since time.Time, last *metav1.Time, conditions []metav1.Condition) error {
	if !meta.IsStatusConditionTrue(conditions, v1alpha1.ConditionReady) {
		return fmt.Errorf("Ready = %+v", meta.FindStatusCondition(conditions, v1alpha1.ConditionReady))
	}
	if last == nil || last.Time.Before(since) {
		return fmt.Errorf("last looked at %s, want %s or later", last, since)
	}
	return nil
}

// upgradeObjects lists everything that this test creates or causes. It goes by
// the names, because an operator may change the labels.
func (h *harness) upgradeObjects(ctx context.Context) ([]unstructured.Unstructured, error) {
	type source struct {
		kind      client.Object
		namespace string
	}
	sources := []source{
		// First, because an operator writes the rest again as long as these exist.
		{&v1alpha1.WildcardCertificatePolicy{}, ""},
		{&v1alpha1.KeyVaultCertificateSync{}, certNamespace},
		{&cmapi.Certificate{}, certNamespace},
		{&corev1.Secret{}, certNamespace},
		{&gatewayv1.Gateway{}, appNamespace},
		{&gatewayv1.HTTPRoute{}, appNamespace},
	}
	if certManagerRuns() {
		// A new one means that a certificate was issued again.
		sources = append(sources, source{&cmapi.CertificateRequest{}, certNamespace})
	}
	var objects []unstructured.Unstructured
	for _, from := range sources {
		gvk, err := h.client.GroupVersionKindFor(from.kind)
		if err != nil {
			return nil, err
		}
		// Unstructured, so that a field counts even if these types do not know it.
		var list unstructured.UnstructuredList
		list.SetGroupVersionKind(gvk)
		if err := h.client.List(ctx, &list, client.InNamespace(from.namespace)); err != nil {
			return nil, fmt.Errorf("listing every %s: %w", gvk.Kind, err)
		}
		for _, object := range list.Items {
			name := object.GetName()
			// A policy is not in one of our namespaces, so only its exact name counts.
			if slices.Contains(upgradePolicies, name) || from.namespace != "" && strings.Contains(name, "upgrade") {
				objects = append(objects, object)
			}
		}
	}
	return objects, nil
}

// removeUpgradeObjects cleans up for the next version. After a failure everything
// stays, see mustCreatePolicy.
func (h *harness) removeUpgradeObjects(t *testing.T) {
	if t.Failed() {
		return
	}
	eventually(t, time.Minute, func() error {
		objects, err := h.upgradeObjects(t.Context())
		if err != nil {
			return err
		}
		for i := range objects {
			if err := h.client.Delete(t.Context(), &objects[i]); client.IgnoreNotFound(err) != nil {
				return err
			}
		}
		if len(objects) > 0 {
			return fmt.Errorf("%d objects are still there, first %s %s",
				len(objects), objects[0].GetKind(), objects[0].GetName())
		}
		return nil
	})
}

// snapshot is what an upgrade must not change: the fields of every object, and
// how often each certificate was imported.
type snapshot map[string]map[string]string

func (h *harness) snapshot(t *testing.T) snapshot {
	t.Helper()
	objects, err := h.upgradeObjects(t.Context())
	if err != nil {
		t.Fatalf("taking a snapshot: %v", err)
	}
	taken := snapshot{}
	for _, object := range objects {
		content := object.Object
		// While it issues, cert-manager keeps the next key in a Secret of its own.
		if object.GetKind() == "Secret" && content["type"] != string(corev1.SecretTypeTLS) {
			continue
		}
		// Every write changes these two, also one that only updates status.
		unstructured.RemoveNestedField(content, "metadata", "resourceVersion")
		unstructured.RemoveNestedField(content, "metadata", "managedFields")

		fields := map[string]string{}
		flatten(fields, "metadata", content["metadata"])
		flatten(fields, "spec", content["spec"])
		// What a listener serves. The rest of status is free to change.
		for _, field := range []string{"vaultCertificateVersion", "secretIdentifier"} {
			if value, ok, _ := unstructured.NestedString(content, "status", field); ok {
				fields["status."+field] = value
			}
		}
		if data, ok := content["data"]; ok {
			// Hashed, to keep private keys out of the test's output.
			fields["data"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(fmt.Sprint(data))))
		}
		name := strings.TrimPrefix(client.ObjectKeyFromObject(&object).String(), "/")
		taken[object.GetKind()+" "+name] = fields
	}
	for _, imported := range h.vault.Imports() {
		if strings.Contains(imported.Name, "upgrade") {
			taken["Key Vault certificate "+imported.Name] = map[string]string{
				"imports": fmt.Sprint(h.vault.ImportCount(imported.Name)),
			}
		}
	}
	return taken
}

// settle waits until nothing changes any more. cert-manager sometimes issues a new
// certificate twice within a second, and the second import must not look like the
// work of the new program.
func (h *harness) settle(t *testing.T) {
	t.Helper()
	last := h.snapshot(t)
	eventually(t, time.Minute, func() error {
		time.Sleep(3 * time.Second)
		before := last
		last = h.snapshot(t)
		if differences := before.diff(last); len(differences) > 0 {
			return fmt.Errorf("still changing: %s", strings.Join(differences, "; "))
		}
		return nil
	})
}

// upgraded returns what a snapshot has to be after an upgrade. It is the list of all
// that an upgrade changes.
func (s snapshot) upgraded() snapshot {
	after := snapshot{}
	for object, fields := range s {
		fields = maps.Clone(fields)
		after[object] = fields
		// Versions before 0.2.0 set a finalizer, and the new program takes it off.
		if fields["metadata.finalizers[0]"] == v1alpha1.FinalizerName {
			delete(fields, "metadata.finalizers[0]")
		}
		// Since 0.4.0 it writes down what it made a resource for.
		policy, generated := fields["metadata.labels."+v1alpha1.LabelPolicy]
		if !generated {
			continue
		}
		const covers = "annotations." + v1alpha1.AnnotationCovers
		purpose := "zone:" + strings.TrimPrefix(policy, "e2e-") + ".example"
		kind, _, _ := strings.Cut(object, " ")
		if kind == "Certificate" || kind == "KeyVaultCertificateSync" {
			fields["metadata."+covers] = purpose
		}
		// Since 0.5.1 the Secret says it as well. cert-manager takes that from the Certificate
		// and issues nothing.
		if template := "spec.secretTemplate." + covers; kind == "Certificate" && fields[template] == "" {
			fields[template] = purpose
			fields["metadata.generation"] = nextGeneration(fields["metadata.generation"])
		}
		if kind == "Secret" && certManagerRuns() {
			fields["metadata."+covers] = purpose
		}
	}
	return after
}

// nextGeneration is what the API server counts up when a spec changes.
func nextGeneration(generation string) string {
	n, _ := strconv.Atoi(generation)
	return strconv.Itoa(n + 1)
}

// flatten gives every single value a path, so that a difference names the field
// and not the whole object.
func flatten(fields map[string]string, path string, value any) {
	switch value := value.(type) {
	case nil:
	case map[string]any:
		for key, item := range value {
			flatten(fields, path+"."+key, item)
		}
	case []any:
		for i, item := range value {
			flatten(fields, fmt.Sprintf("%s[%d]", path, i), item)
		}
	default:
		fields[path] = fmt.Sprint(value)
	}
}

// diff describes every difference between two snapshots.
func (s snapshot) diff(after snapshot) []string {
	var differences []string
	for _, object := range allKeys(s, after) {
		was, existed := s[object]
		is, exists := after[object]
		switch {
		case !exists:
			differences = append(differences, object+" is gone")
		case !existed:
			differences = append(differences, object+" is new")
		default:
			for _, field := range allKeys(was, is) {
				if was[field] != is[field] {
					differences = append(differences,
						fmt.Sprintf("%s: %s was %q, is %q", object, field, was[field], is[field]))
				}
			}
		}
	}
	return differences
}

func allKeys[V any](a, b map[string]V) []string {
	all := maps.Clone(a)
	maps.Copy(all, b)
	return slices.Sorted(maps.Keys(all))
}
