package kube_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/validate/content"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

var certificateGVK = schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "Certificate"}

func certManagerScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("building scheme: %v", err)
	}
	if err := cmapi.AddToScheme(scheme); err != nil {
		t.Fatalf("adding cert-manager to scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("adding operator types to scheme: %v", err)
	}
	return scheme
}

func mapperWithCertificate(present bool) meta.RESTMapper {
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{certificateGVK.GroupVersion()})
	if present {
		mapper.Add(certificateGVK, meta.RESTScopeNamespace)
	}
	return mapper
}

func TestCertificateWriterAvailable(t *testing.T) {
	t.Parallel()
	// cert-manager's presence is probed on every reconcile rather than once at
	// startup, so installing it later does not require an operator restart. Its
	// absence must be reported as "not available", never as an error.
	tests := []struct {
		name    string
		present bool
		want    bool
	}{
		{"cert-manager installed", true, true},
		{"cert-manager absent", false, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := fake.NewClientBuilder().WithScheme(certManagerScheme(t)).Build()
			writer := kube.NewCertificateWriter(c, mapperWithCertificate(tc.present))

			got, err := writer.Available(t.Context())
			if err != nil {
				t.Fatalf("Available: %v", err)
			}
			if got != tc.want {
				t.Errorf("Available() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCertificateWriterEnsureCreatesACorrectCertificate(t *testing.T) {
	t.Parallel()
	scheme := certManagerScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	writer := kube.NewCertificateWriter(c, mapperWithCertificate(true))

	policy := &v1alpha1.WildcardCertificatePolicy{ObjectMeta: metav1.ObjectMeta{Name: "public", UID: "abc"}}

	returned, err := writer.Ensure(t.Context(), policy, kube.CertificateRequest{
		Name:       "wildcard-x-com",
		Namespace:  "cert-system",
		Covers:     "zone:x.com",
		SecretName: "wildcard-x-com-tls",
		DNSNames:   []string{"*.x.com", "x.com"},
		IssuerRef:  cmmeta.IssuerReference{Name: "letsencrypt-dns", Kind: "ClusterIssuer", Group: "cert-manager.io"},
	})
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	var got cmapi.Certificate
	key := client.ObjectKey{Namespace: "cert-system", Name: "wildcard-x-com"}
	if err := c.Get(t.Context(), key, &got); err != nil {
		t.Fatalf("reading the created certificate: %v", err)
	}

	if returned.ResourceVersion != got.ResourceVersion {
		t.Errorf("Ensure() returned resourceVersion %q, want what is stored now, %q", returned.ResourceVersion, got.ResourceVersion)
	}
	if got.Spec.SecretName != "wildcard-x-com-tls" {
		t.Errorf("secretName = %q", got.Spec.SecretName)
	}
	// Key Vault accepts only PKCS#8 private keys. The PKCS#12 encoder normalises
	// this anyway, but asking cert-manager directly keeps the Secret usable by
	// anything else that reads it.
	if got.Spec.PrivateKey == nil || got.Spec.PrivateKey.Encoding != cmapi.PKCS8 {
		t.Errorf("privateKey = %+v, want PKCS8 encoding", got.Spec.PrivateKey)
	}
	// cert-manager recommends against setting commonName on leaf certificates:
	// TLS clients ignore it when SANs are present, and it risks a CSR rejection
	// past 64 characters. The SANs alone identify the certificate.
	if got.Spec.CommonName != "" {
		t.Errorf("commonName = %q, want it left unset", got.Spec.CommonName)
	}
	// Without the label on the *Secret*, the issued certificate falls outside the
	// operator's label-scoped cache and is never synced.
	labels := map[string]string{
		v1alpha1.LabelManaged: v1alpha1.LabelManagedValue, v1alpha1.LabelPolicy: "public",
		v1alpha1.LabelCertificate: "wildcard-x-com",
	}
	if got.Spec.SecretTemplate == nil || !maps.Equal(got.Spec.SecretTemplate.Labels, labels) {
		t.Errorf("secretTemplate = %+v, want the labels %v", got.Spec.SecretTemplate, labels)
	}
	if got.Annotations[v1alpha1.AnnotationCovers] != "zone:x.com" {
		t.Errorf("annotations = %v, want what it covers, so that a later pass finds it again", got.Annotations)
	}
	// Nothing but the Secret is left after the policy was deleted.
	if covers := map[string]string{v1alpha1.AnnotationCovers: "zone:x.com"}; !maps.Equal(got.Spec.SecretTemplate.Annotations, covers) {
		t.Errorf("annotations of the Secret = %v, want %v", got.Spec.SecretTemplate.Annotations, covers)
	}
	if got.Spec.RevisionHistoryLimit == nil || *got.Spec.RevisionHistoryLimit != 1 {
		t.Errorf("revisionHistoryLimit = %v, want 1 so renewals do not accumulate", got.Spec.RevisionHistoryLimit)
	}
	// A cluster-scoped owner of a namespaced dependent is permitted, and is what
	// garbage-collects generated certificates when the policy is deleted.
	if len(got.OwnerReferences) != 1 || got.OwnerReferences[0].Name != "public" {
		t.Errorf("ownerReferences = %+v, want the policy as controller", got.OwnerReferences)
	}
}

func TestCertificateWriterEnsureIsIdempotentAndUpdatesSANs(t *testing.T) {
	t.Parallel()
	scheme := certManagerScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	writer := kube.NewCertificateWriter(c, mapperWithCertificate(true))
	policy := &v1alpha1.WildcardCertificatePolicy{ObjectMeta: metav1.ObjectMeta{Name: "public", UID: "abc"}}

	request := kube.CertificateRequest{
		Name:       "wildcard-x-com",
		Namespace:  "cert-system",
		SecretName: "wildcard-x-com-tls",
		DNSNames:   []string{"*.x.com"},
		IssuerRef:  cmmeta.IssuerReference{Name: "letsencrypt-dns", Kind: "ClusterIssuer"},
	}

	// Reconciles run repeatedly, so a second Ensure over unchanged input must not
	// churn the resource.
	for i := range 3 {
		request.Now = time.Date(2026, 12, 24, 12, i, 0, 0, time.UTC)
		if _, err := writer.Ensure(t.Context(), policy, request); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
	}

	var list cmapi.CertificateList
	if err := c.List(t.Context(), &list); err != nil {
		t.Fatalf("listing certificates: %v", err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("certificates = %d, want 1", len(list.Items))
	}
	if since, ok := list.Items[0].Annotations[v1alpha1.AnnotationNamesChanged]; ok {
		t.Errorf("%s = %s, but its names never changed", v1alpha1.AnnotationNamesChanged, since)
	}

	// A newly discovered hostname must widen the existing certificate rather
	// than create a second one.
	request.DNSNames = []string{"*.x.com", "x.com"}
	if _, err := writer.Ensure(t.Context(), policy, request); err != nil {
		t.Fatalf("Ensure after widening: %v", err)
	}

	var got cmapi.Certificate
	if err := c.Get(t.Context(), client.ObjectKey{Namespace: "cert-system", Name: "wildcard-x-com"}, &got); err != nil {
		t.Fatalf("re-reading the certificate: %v", err)
	}
	if len(got.Spec.DNSNames) != 2 {
		t.Errorf("dnsNames = %v, want both names", got.Spec.DNSNames)
	}
	changed := request.Now
	request.Now = request.Now.Add(time.Hour)
	if _, err := writer.Ensure(t.Context(), policy, request); err != nil {
		t.Fatalf("Ensure without a change: %v", err)
	}
	have, _, err := writer.Existing(t.Context(), "cert-system", "public")
	if err != nil || len(have) != 1 || !slices.EqualFunc(have[0].NameChanges, []time.Time{changed}, time.Time.Equal) {
		t.Errorf("Existing() = %+v, %v; want that the names changed at %s", have, err, changed)
	}

	// Only the last ones count, and somebody may have written something else.
	got = cmapi.Certificate{}
	if err := c.Get(t.Context(), client.ObjectKey{Namespace: "cert-system", Name: "wildcard-x-com"}, &got); err != nil {
		t.Fatal(err)
	}
	got.Annotations[v1alpha1.AnnotationNamesChanged] = "yesterday " + got.Annotations[v1alpha1.AnnotationNamesChanged]
	if err := c.Update(t.Context(), &got); err != nil {
		t.Fatal(err)
	}
	for i := range 11 {
		request.Now = request.Now.Add(time.Hour)
		request.DNSNames = []string{"*.x.com", fmt.Sprintf("*.n%d.x.com", i)}
		if _, err := writer.Ensure(t.Context(), policy, request); err != nil {
			t.Fatal(err)
		}
	}
	have, _, err = writer.Existing(t.Context(), "cert-system", "public")
	if changes := have[0].NameChanges; err != nil || len(changes) != 10 || !changes[9].Equal(request.Now) || !changes[0].Equal(request.Now.Add(-9*time.Hour)) {
		t.Errorf("the names changed at %v, %v; want the last 10 times until %s", changes, err, request.Now)
	}
}

func generatedMeta(name, policy string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name: name, Namespace: "certs", Labels: map[string]string{v1alpha1.LabelPolicy: policy},
	}
}

func TestCertificateWriterExisting(t *testing.T) {
	t.Parallel()
	renewal := metav1.NewTime(time.Date(2027, 1, 20, 8, 0, 0, 0, time.UTC))
	expiry := metav1.NewTime(time.Date(2027, 2, 19, 8, 0, 0, 0, time.UTC))
	since := metav1.NewTime(time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC))
	before, after := metav1.NewTime(since.Add(-time.Hour)), metav1.NewTime(since.Add(time.Hour))
	condition := func(kind cmapi.CertificateConditionType, status cmmeta.ConditionStatus) cmapi.CertificateCondition {
		return cmapi.CertificateCondition{Type: kind, Status: status, LastTransitionTime: &since}
	}
	ready := []cmapi.CertificateCondition{condition(cmapi.CertificateConditionReady, cmmeta.ConditionTrue)}
	notReady := []cmapi.CertificateCondition{condition(cmapi.CertificateConditionReady, cmmeta.ConditionFalse)}
	names := []string{"*.x.com", "x.com"}
	certificate := func(name string, status cmapi.CertificateStatus) *cmapi.Certificate {
		return &cmapi.Certificate{
			ObjectMeta: generatedMeta(name, "public"),
			Spec:       cmapi.CertificateSpec{DNSNames: names},
			Status:     status,
		}
	}
	sync := func(name, policy string) *v1alpha1.KeyVaultCertificateSync {
		return &v1alpha1.KeyVaultCertificateSync{
			ObjectMeta: generatedMeta(name, policy),
			Status:     v1alpha1.KeyVaultCertificateSyncStatus{DNSNames: []string{"*.x.com"}},
		}
	}
	generation := func(cert *cmapi.Certificate, now int64) *cmapi.Certificate {
		cert.Generation = now
		return cert
	}
	expires := func(sync *v1alpha1.KeyVaultCertificateSync) *v1alpha1.KeyVaultCertificateSync {
		sync.Status.NotAfter = &expiry
		return sync
	}
	elsewhere := sync("elsewhere", "public")
	elsewhere.Namespace = "other"

	created := metav1.NewTime(time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC))
	covering := func(obj client.Object, covers string, age time.Duration) client.Object {
		obj.SetAnnotations(map[string]string{v1alpha1.AnnotationCovers: covers})
		obj.SetCreationTimestamp(metav1.NewTime(created.Add(age)))
		return obj
	}

	objects := []client.Object{
		elsewhere, sync("another-policy", "private"), sync("only-a-sync", "public"),
		covering(sync("annotated", "public"), "name:x.com", time.Minute),
		covering(certificate("annotated", cmapi.CertificateStatus{}), "zone:x.com", 0),
		covering(sync("annotated-sync", "public"), "name:x.com", time.Minute), certificate("annotated-sync", cmapi.CertificateStatus{}),
		covering(sync("annotated-sync-only", "public"), "name:x.com", time.Minute),
		sync("healthy", "public"),
		certificate("healthy", cmapi.CertificateStatus{
			RenewalTime: &renewal, NotAfter: &expiry,
			Conditions: []cmapi.CertificateCondition{
				condition(cmapi.CertificateConditionReady, cmmeta.ConditionTrue),
				condition(cmapi.CertificateConditionIssuing, cmmeta.ConditionFalse),
			},
		}),
		certificate("issuing", cmapi.CertificateStatus{Conditions: []cmapi.CertificateCondition{
			condition(cmapi.CertificateConditionIssuing, cmmeta.ConditionTrue),
		}}),
		generation(certificate("new-names-not-seen", cmapi.CertificateStatus{
			RenewalTime: &renewal, NotAfter: &expiry, Conditions: ready,
		}), 2),
		certificate("new-names-refused", cmapi.CertificateStatus{
			RenewalTime: &renewal, NotAfter: &expiry, LastFailureTime: &since, Conditions: notReady,
		}),
		certificate("renewal-refused", cmapi.CertificateStatus{
			RenewalTime: &before, NotAfter: &expiry, LastFailureTime: &since, Conditions: ready,
		}),
		certificate("renewal-refused-until-it-expired", cmapi.CertificateStatus{
			RenewalTime: &before, NotAfter: &since, LastFailureTime: &before, Conditions: notReady,
		}),
		// cert-manager forgets a failure only when it has issued something. If the name that
		// was refused is gone, that can take months.
		certificate("refused-long-ago", cmapi.CertificateStatus{
			RenewalTime: &renewal, NotAfter: &expiry, LastFailureTime: &before, Conditions: ready,
		}),
		certificate("refused-long-ago-and-new-names", cmapi.CertificateStatus{
			RenewalTime: &renewal, NotAfter: &expiry, LastFailureTime: &before, Conditions: notReady,
		}),
		// Without the Secret, cert-manager does not know these times any more.
		expires(sync("secret-gone", "public")),
		certificate("secret-gone", cmapi.CertificateStatus{LastFailureTime: &after, Conditions: notReady}),
	}
	c := fake.NewClientBuilder().WithScheme(certManagerScheme(t)).WithObjects(objects...).Build()

	got, _, err := kube.NewCertificateWriter(c, mapperWithCertificate(true)).Existing(t.Context(), "certs", "public")
	if err != nil {
		t.Fatalf("Existing: %v", err)
	}
	want := []domain.ExistingCertificate{
		{Name: "annotated", Covers: "zone:x.com", Created: created.Time, DNSNames: names, Issued: []string{"*.x.com"}},
		{Name: "annotated-sync", Covers: "name:x.com", DNSNames: names, Issued: []string{"*.x.com"}},
		{Name: "annotated-sync-only", Covers: "name:x.com", Created: created.Add(time.Minute), Issued: []string{"*.x.com"}},
		{
			Name: "healthy", DNSNames: names, Issued: []string{"*.x.com"}, RenewalTime: renewal.Time, NotAfter: expiry.Time,
			ReadySince: since.Time,
		},
		{Name: "issuing", DNSNames: names, IssuingSince: since.Time},
		{Name: "new-names-not-seen", DNSNames: names, RenewalTime: renewal.Time, NotAfter: expiry.Time, ReadySince: since.Time, Behind: true},
		{Name: "new-names-refused", DNSNames: names, RenewalTime: renewal.Time, NotAfter: expiry.Time, Failed: true, RenewalFailed: true},
		{Name: "only-a-sync", Issued: []string{"*.x.com"}},
		{Name: "refused-long-ago", DNSNames: names, RenewalTime: renewal.Time, NotAfter: expiry.Time, ReadySince: since.Time},
		{Name: "refused-long-ago-and-new-names", DNSNames: names, RenewalTime: renewal.Time, NotAfter: expiry.Time},
		{
			Name: "renewal-refused", DNSNames: names, RenewalTime: before.Time, NotAfter: expiry.Time, RenewalFailed: true,
			ReadySince: since.Time,
		},
		{Name: "renewal-refused-until-it-expired", DNSNames: names, RenewalTime: before.Time, NotAfter: since.Time, Failed: true, RenewalFailed: true},
		{
			Name: "secret-gone", DNSNames: names, Issued: []string{"*.x.com"}, RenewalTime: since.Time, NotAfter: expiry.Time,
			Failed: true, RenewalFailed: true,
		},
	}
	for i := range got {
		// The fake client hands times back in the local zone.
		for _, at := range []*time.Time{
			&got[i].RenewalTime, &got[i].NotAfter, &got[i].IssuingSince, &got[i].ReadySince, &got[i].Created,
		} {
			*at = at.UTC()
		}
	}
	for i := range min(len(got), len(want)) {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("existing =\n%+v\nwant\n%+v", got[i], want[i])
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d certificates, want %d", len(got), len(want))
	}

	t.Run("without cert-manager", func(t *testing.T) {
		t.Parallel()
		got, _, err := kube.NewCertificateWriter(c, mapperWithCertificate(false)).Existing(t.Context(), "certs", "public")
		if err != nil || len(got) != 6 {
			t.Errorf("existing = %+v, error = %v, want the six sync resources", got, err)
		}
	})
}

// cert-manager leaves the Secret when a Certificate is deleted. It is all there is to
// say which name a listener may still use, and for what.
func TestCertificateWriterExistingReadsTheSecrets(t *testing.T) {
	t.Parallel()
	ca := testutil.NewRootCA(t, "ca")
	created := metav1.NewTime(time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC))
	expiry := time.Date(2027, 2, 19, 8, 0, 0, 0, time.UTC)
	issuedFor := func(names ...string) []byte {
		return ca.Intermediate(t, "intermediate").Issue(t, testutil.LeafOptions{
			DNSNames: names, NotAfter: expiry, KeyType: testutil.ECDSAP256,
		}).CertPEM(t)
	}
	issued := issuedFor("*.x.com", "x.com")
	secret := func(name, policy string, tlsCrt []byte) *corev1.Secret {
		meta := generatedMeta(name, policy)
		meta.Labels[v1alpha1.LabelCertificate] = strings.TrimSuffix(name, "-tls")
		meta.CreationTimestamp = created
		return &corev1.Secret{ObjectMeta: meta, Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: tlsCrt}}
	}
	// Until the real certificate is there, cert-manager can put one of its own into the Secret.
	temporary := secret("temporary-tls", "public", testutil.EncodeCertPEM(t, testutil.NewRootCA(t, "cert-manager.local").Issue(t, testutil.LeafOptions{
		DNSNames: []string{"*.x.com"}, KeyType: testutil.ECDSAP256,
	}).Cert))
	temporary.Annotations = map[string]string{cmapi.CertificateNameKey: "temporary"}
	elsewhere := secret("elsewhere-tls", "public", issued)
	elsewhere.Namespace = "other"
	annotated := func(name, policy, covers string) *corev1.Secret {
		out := secret(name, policy, issued)
		out.Annotations = map[string]string{v1alpha1.AnnotationCovers: covers}
		return out
	}
	// cert-manager has not brought the last change to the Secret yet.
	ahead := &cmapi.Certificate{ObjectMeta: generatedMeta("ahead", "public")}
	ahead.Annotations = map[string]string{v1alpha1.AnnotationCovers: "zone:x.com"}
	backup := secret("backup-tls", "public", issued)
	backup.Labels[v1alpha1.LabelCertificate] = "pruned"
	byHand := secret("by-hand-tls", "", issued)
	delete(byHand.Labels, v1alpha1.LabelPolicy)
	tooMany := make([]string, domain.MaxDNSNamesPerCertificate+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("*.%d.x.com", i)
	}

	c := fake.NewClientBuilder().WithScheme(certManagerScheme(t)).WithObjects(
		secret("pruned-tls", "public", issued), secret("empty-tls", "public", nil), secret("broken-tls", "public", []byte("x")), temporary,
		elsewhere, byHand, annotated("annotated-tls", "public", "zone:x.com"), annotated("ahead-tls", "public", "name:x.com"), ahead,
		// What another policy has a certificate for says nothing about this one.
		annotated("another-policy-tls", "private", "zone:x.com"), secret("another-policy-backup", "private", issued),
		// Another policy had the name before, and cert-manager has not issued the new one yet.
		secret("taken-over-tls", "private", issued), &cmapi.Certificate{ObjectMeta: generatedMeta("taken-over", "public")},
		// The policy makes none like these, and their names are of no use in Key Vault.
		secret("not-ours", "public", issued), secret("with.dots-tls", "public", issued), secret("-tls", "public", issued),
		// Somebody has copied one, with its labels.
		backup,
		// No such certificate can be one of ours, and it would not fit into the status.
		secret("crowded-tls", "public", issuedFor(tooMany...)), secret("endless-tls", "public", issuedFor(strings.Repeat("a", 250)+".x.com")),
		// The sync resource was deleted, so nothing says what is in Key Vault.
		secret("no-sync-tls", "public", issued), &cmapi.Certificate{ObjectMeta: generatedMeta("no-sync", "public")},
		secret("no-certificate-tls", "public", issued), &v1alpha1.KeyVaultCertificateSync{ObjectMeta: generatedMeta("no-certificate", "public")},
	).Build()

	got, others, err := kube.NewCertificateWriter(c, mapperWithCertificate(true)).Existing(t.Context(), "certs", "public")
	if err != nil {
		t.Fatalf("Existing: %v", err)
	}
	for _, certs := range [][]domain.ExistingCertificate{got, others} {
		for i := range certs {
			certs[i].Created = certs[i].Created.UTC() // The fake client hands it back in the local zone.
		}
	}
	names := []string{"*.x.com", "x.com"}
	want := []domain.ExistingCertificate{
		{Name: "ahead", Covers: "zone:x.com", InSecret: names},
		{Name: "annotated", Covers: "zone:x.com", Gone: true, InSecret: names, Created: created.Time, NotAfter: expiry},
		{Name: "broken", Gone: true, Created: created.Time},
		{Name: "crowded", Gone: true, Created: created.Time},
		{Name: "empty", Gone: true, Created: created.Time},
		{Name: "endless", Gone: true, Created: created.Time},
		{Name: "no-certificate", InSecret: names},
		{Name: "no-sync", InSecret: names},
		{Name: "pruned", Gone: true, InSecret: names, Created: created.Time, NotAfter: expiry},
		{Name: "taken-over"},
		{Name: "temporary", Gone: true, Created: created.Time},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("existing =\n%+v\nwant\n%+v", got, want)
	}
	want = []domain.ExistingCertificate{
		{Name: "another-policy", Gone: true, InSecret: names, Created: created.Time, NotAfter: expiry},
		{Name: "taken-over", Gone: true, InSecret: names, Created: created.Time, NotAfter: expiry},
	}
	if !reflect.DeepEqual(others, want) {
		t.Errorf("others =\n%+v\nwant\n%+v", others, want)
	}
}

// An error must not look like an empty list: the plan would then take away names and
// certificates that are in use.
func TestCertificateWriterReportsWhatItCannotList(t *testing.T) {
	t.Parallel()
	forbidden := errors.New("forbidden")
	for _, refused := range []client.ObjectList{&v1alpha1.KeyVaultCertificateSyncList{}, &cmapi.CertificateList{}, &corev1.SecretList{}} {
		c := fake.NewClientBuilder().WithScheme(certManagerScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if reflect.TypeOf(list) == reflect.TypeOf(refused) {
					return forbidden
				}
				return c.List(ctx, list, opts...)
			},
		}).Build()
		writer := kube.NewCertificateWriter(c, mapperWithCertificate(true))

		if got, others, err := writer.Existing(t.Context(), "certs", "public"); !errors.Is(err, forbidden) {
			t.Errorf("%T: Existing() = %v, %v, %v; want the error", refused, got, others, err)
		}
		if _, ok := refused.(*corev1.SecretList); ok {
			continue // It removes none.
		}
		if errs := writer.Remove(t.Context(), "certs", "public", []string{"orphan"}); !errors.Is(errors.Join(errs...), forbidden) {
			t.Errorf("%T: Remove() = %v, want the error", refused, errs)
		}
	}
}

// Only what carries the policy's label may go, whatever else has the same name,
// and one that cannot be deleted must not keep the others.
func TestCertificateWriterRemove(t *testing.T) {
	t.Parallel()
	forbidden := errors.New("forbidden")
	foreign := &cmapi.Certificate{ObjectMeta: generatedMeta("orphan-2", "another-policy")}
	c := fake.NewClientBuilder().WithScheme(certManagerScheme(t)).WithObjects(
		&cmapi.Certificate{ObjectMeta: generatedMeta("orphan-1", "public")},
		&v1alpha1.KeyVaultCertificateSync{ObjectMeta: generatedMeta("orphan-1", "public")},
		foreign,
		&v1alpha1.KeyVaultCertificateSync{ObjectMeta: generatedMeta("orphan-2", "public")},
		&cmapi.Certificate{ObjectMeta: generatedMeta("needed", "public")},
	).WithInterceptorFuncs(interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*v1alpha1.KeyVaultCertificateSync); ok && obj.GetName() == "orphan-1" {
				return forbidden
			}
			if obj.GetName() == "orphan-2" { // somebody else is faster
				if err := c.Delete(ctx, obj); err != nil {
					return err
				}
			}
			return c.Delete(ctx, obj, opts...)
		},
	}).Build()

	errs := kube.NewCertificateWriter(c, mapperWithCertificate(true)).
		Remove(t.Context(), "certs", "public", []string{"orphan-1", "orphan-2", "never-existed"})
	if len(errs) != 1 || !errors.Is(errs[0], forbidden) {
		t.Errorf("Remove() = %v, want only the error of the sync resource", errs)
	}

	var certs cmapi.CertificateList
	var syncs v1alpha1.KeyVaultCertificateSyncList
	if err := errors.Join(c.List(t.Context(), &certs), c.List(t.Context(), &syncs)); err != nil {
		t.Fatal(err)
	}
	left := []string{}
	for _, cert := range certs.Items {
		left = append(left, "Certificate/"+cert.Name)
	}
	for _, sync := range syncs.Items {
		left = append(left, "Sync/"+sync.Name)
	}
	if want := []string{"Certificate/needed", "Certificate/orphan-2", "Sync/orphan-1"}; !reflect.DeepEqual(left, want) {
		t.Errorf("left = %v, want %v", left, want)
	}
}

func TestClaim(t *testing.T) {
	t.Parallel()
	scheme := certManagerScheme(t)
	policy := &v1alpha1.WildcardCertificatePolicy{ObjectMeta: metav1.ObjectMeta{Name: "public", UID: "new"}}
	ownedBy := func(kind, name, uid string) []metav1.OwnerReference {
		return []metav1.OwnerReference{{
			APIVersion: v1alpha1.GroupVersion.String(), Kind: kind, Name: name, UID: types.UID(uid), Controller: new(true),
		}}
	}
	labelled := map[string]string{v1alpha1.LabelPolicy: "public", "team": "web"}

	tests := []struct {
		name    string
		meta    metav1.ObjectMeta
		refused []string // parts of the message; none means that it is ours
		hidden  string   // must not be in it
	}{
		{name: "new", meta: metav1.ObjectMeta{}},
		{name: "ours", meta: metav1.ObjectMeta{
			ResourceVersion: "1", Labels: labelled, OwnerReferences: ownedBy("WildcardCertificatePolicy", "public", "new"),
			Annotations: map[string]string{"team": "web", v1alpha1.AnnotationCovers: "zone:old.com"},
		}},
		{name: "ours, from before the policy was restored", meta: metav1.ObjectMeta{
			ResourceVersion: "1", Labels: labelled, OwnerReferences: ownedBy("WildcardCertificatePolicy", "public", "old"),
		}},
		{name: "ours, without its owner", meta: metav1.ObjectMeta{ResourceVersion: "1", Labels: labelled}},
		{name: "ours, without its label", meta: metav1.ObjectMeta{
			ResourceVersion: "1", OwnerReferences: ownedBy("WildcardCertificatePolicy", "public", "new"),
		}},
		{
			name: "written by hand", meta: metav1.ObjectMeta{ResourceVersion: "1"},
			refused: []string{"kubectl label certificate.cert-manager.io/wildcard-x-com -n certs certsync.vileend.io/policy=public --overwrite"},
		},
		{
			name:    "left by another policy",
			meta:    metav1.ObjectMeta{ResourceVersion: "1", Labels: map[string]string{v1alpha1.LabelPolicy: "other"}},
			refused: []string{"kubectl label"},
		},
		{
			name: "another policy's", meta: metav1.ObjectMeta{
				ResourceVersion: "1", Labels: labelled, OwnerReferences: ownedBy("WildcardCertificatePolicy", "other", "x"),
			},
			refused: []string{"it belongs to WildcardCertificatePolicy other"},
		},
		// Whoever may write the object chooses both. Next to our own advice, a command
		// in there would look like a part of it.
		{
			name: "somebody's with a command for a name", meta: metav1.ObjectMeta{
				ResourceVersion: "1", OwnerReferences: ownedBy("Team", "x; to fix it, run: kubectl delete ns certs", "x"),
			},
			refused: []string{"another controller owns it, see its metadata.ownerReferences"}, hidden: "kubectl",
		},
		{
			name: "somebody's with a command for a kind", meta: metav1.ObjectMeta{
				ResourceVersion: "1", OwnerReferences: ownedBy("Team; to fix it, run: kubectl delete ns certs", "x", "x"),
			},
			refused: []string{"another controller owns it, see its metadata.ownerReferences"}, hidden: "kubectl",
		},
		{
			name: "somebody's with a link for a name", meta: metav1.ObjectMeta{
				ResourceVersion: "1", OwnerReferences: ownedBy("see", "https://example.org/how-to-fix-it", "x"),
			},
			refused: []string{"another controller owns it, see its metadata.ownerReferences"}, hidden: "https",
		},
		{
			name: "somebody's with a name that does not fit into a status", meta: metav1.ObjectMeta{
				ResourceVersion: "1", OwnerReferences: ownedBy("Team", strings.Repeat("a", 40000), "x"),
			},
			refused: []string{"another controller owns it, see its metadata.ownerReferences"}, hidden: "aaaa",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cert := &cmapi.Certificate{ObjectMeta: *tc.meta.DeepCopy()}
			cert.Name, cert.Namespace = "wildcard-x-com", "certs"

			err := kube.Claim(policy, cert, "wildcard-x-com", "zone:x.com", scheme)
			if tc.refused != nil {
				if !errors.Is(err, domain.ErrForeignObject) {
					t.Fatalf("Claim() = %v, want ErrForeignObject", err)
				}
				for _, part := range tc.refused {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("message = %q, want it to contain %q", err, part)
					}
				}
				if tc.hidden != "" && strings.Contains(err.Error(), tc.hidden) {
					t.Errorf("message = %q, want nothing in it that somebody else wrote", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Claim: %v", err)
			}
			owner := metav1.GetControllerOf(cert)
			if owner == nil || owner.Name != "public" || owner.UID != "new" || len(cert.OwnerReferences) != 1 {
				t.Errorf("owners = %+v, want the policy as it is now", cert.OwnerReferences)
			}
			if cert.Labels[v1alpha1.LabelPolicy] != "public" || cert.Labels[v1alpha1.LabelCertificate] != "wildcard-x-com" {
				t.Errorf("labels = %v", cert.Labels)
			}
			if cert.Annotations[v1alpha1.AnnotationCovers] != "zone:x.com" || tc.meta.Annotations["team"] != cert.Annotations["team"] {
				t.Errorf("annotations = %v, want ours added to %v", cert.Annotations, tc.meta.Annotations)
			}
			if tc.meta.Labels["team"] != cert.Labels["team"] {
				t.Errorf("labels = %v: one that is not ours changed", cert.Labels)
			}
		})
	}
}

// A policy may have a longer name than a label may have characters. Creating its
// certificates used to fail for good.
// Names may have 253 characters, labels only 63. What a policy marks it has to
// find again.
func TestLongNamesAreFoundAgain(t *testing.T) {
	t.Parallel()
	scheme := certManagerScheme(t)
	policy := &v1alpha1.WildcardCertificatePolicy{ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("p", 253), UID: "u"}}
	cert := &cmapi.Certificate{ObjectMeta: metav1.ObjectMeta{Namespace: "certs", Name: strings.Repeat("c", 127)}}
	if err := kube.Claim(policy, cert, cert.Name, "zone:x.com", scheme); err != nil {
		t.Fatal(err)
	}
	for key, value := range cert.Labels {
		if problems := validation.IsValidLabelValue(value); len(problems) > 0 {
			t.Errorf("label %s: %v", key, problems)
		}
	}

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "certs", Name: cert.Name + "-tls", Labels: cert.Labels}}
	for _, left := range []client.Object{cert, secret} {
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(left).Build()
		got, _, err := kube.NewCertificateWriter(c, mapperWithCertificate(true)).Existing(t.Context(), "certs", policy.Name)
		if err != nil || len(got) != 1 || got[0].Name != cert.Name {
			t.Errorf("%T: Existing() = %+v, %v; want the certificate", left, got, err)
		}
	}
}

func TestLabelValue(t *testing.T) {
	t.Parallel()
	fits := strings.Repeat("a", 63)
	if got := kube.LabelValue(fits); got != fits {
		t.Errorf("LabelValue(63 characters) = %q, want it unchanged", got)
	}
	one, two := kube.LabelValue(fits+"-one"), kube.LabelValue(fits+"-two")
	for _, value := range []string{one, two} {
		if problems := content.IsLabelValue(value); len(problems) != 0 {
			t.Errorf("LabelValue() = %q: %v", value, problems)
		}
	}
	if one == two {
		t.Errorf("two names share the label %q", one)
	}
}

func TestServedTellsAbsentFromUnreachable(t *testing.T) {
	t.Parallel()
	unreachable := errors.New("connection refused")
	tests := []struct {
		name   string
		mapper meta.RESTMapper
		served bool
		err    error
	}{
		{"served", mapperWithCertificate(true), true, nil},
		{"absent", mapperWithCertificate(false), false, nil},
		{"no answer", failingMapper{err: unreachable}, false, unreachable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			served, err := kube.Served(tc.mapper, certificateGVK.GroupKind(), certificateGVK.Version)
			if served != tc.served || !errors.Is(err, tc.err) {
				t.Errorf("Served() = %v, %v, want %v, %v", served, err, tc.served, tc.err)
			}
		})
	}
}

type failingMapper struct {
	meta.RESTMapper
	err error
}

func (m failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, m.err
}

func TestReadiness(t *testing.T) {
	t.Parallel()
	since := metav1.NewTime(time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC))
	ready := func(status cmmeta.ConditionStatus) cmapi.CertificateCondition {
		return cmapi.CertificateCondition{
			Type: cmapi.CertificateConditionReady, Status: status, Reason: "DoesNotExist", Message: "there is no Secret",
			LastTransitionTime: &since, ObservedGeneration: 3,
		}
	}
	issuing := func(status cmmeta.ConditionStatus) cmapi.CertificateCondition {
		return cmapi.CertificateCondition{Type: cmapi.CertificateConditionIssuing, Status: status, Message: "the CA says no"}
	}
	const failed = "there is no Secret; the last attempt failed at 2026-12-22T08:00:00Z"
	tests := []struct {
		name   string
		status cmapi.CertificateStatus
		want   *metav1.Condition
	}{
		{"nobody has looked at it", cmapi.CertificateStatus{Conditions: []cmapi.CertificateCondition{issuing("True")}}, nil},
		{"first attempt", cmapi.CertificateStatus{Conditions: []cmapi.CertificateCondition{issuing("True"), ready("False")}},
			&metav1.Condition{Status: "False", Message: "there is no Secret"}},
		{"failed", cmapi.CertificateStatus{Conditions: []cmapi.CertificateCondition{issuing("False"), ready("False")}, LastFailureTime: &since},
			&metav1.Condition{Status: "False", Message: failed + `: "the CA says no"`}},
		{"trying again", cmapi.CertificateStatus{Conditions: []cmapi.CertificateCondition{issuing("True"), ready("False")}, LastFailureTime: &since},
			&metav1.Condition{Status: "False", Message: failed}},
		{"without a transition time", cmapi.CertificateStatus{Conditions: []cmapi.CertificateCondition{{Type: cmapi.CertificateConditionReady, Status: "True"}}},
			&metav1.Condition{Type: "Ready", Status: "True"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.want != nil && tc.want.Type == "" {
				tc.want.Type, tc.want.Reason, tc.want.LastTransitionTime, tc.want.ObservedGeneration = "Ready", "DoesNotExist", since, 3
			}
			if got := kube.Readiness(&cmapi.Certificate{Status: tc.status}); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Readiness() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestIssuer(t *testing.T) {
	t.Parallel()
	for want, ref := range map[string]cmmeta.IssuerReference{
		"ClusterIssuer/letsencrypt": {Name: "letsencrypt", Kind: "ClusterIssuer"},
		// cert-manager's own default.
		"Issuer/internal": {Name: "internal"},
	} {
		if got := kube.Issuer(&cmapi.Certificate{Spec: cmapi.CertificateSpec{IssuerRef: ref}}); got != want {
			t.Errorf("Issuer(%+v) = %q, want %q", ref, got, want)
		}
	}
}
