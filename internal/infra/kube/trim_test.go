package kube_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
)

func full(name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name: name, Namespace: "apps", UID: "uid", ResourceVersion: "7", Generation: 3,
		Labels: map[string]string{"team": "web"}, Annotations: map[string]string{"note": "long"},
		ManagedFields: []metav1.ManagedFieldsEntry{{
			Manager: "kubectl", Operation: metav1.ManagedFieldsOperationUpdate, APIVersion: "v1", FieldsType: "FieldsV1", FieldsV1: metav1.NewFieldsV1("{}"),
		}},
	}
}

func trim(t *testing.T, obj client.Object) client.Object {
	t.Helper()
	once, err := kube.Trim(obj)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	before := once.(client.Object).DeepCopyObject()
	// The cache may do it again with what it has.
	twice, err := kube.Trim(once)
	if err != nil || !reflect.DeepEqual(before, twice) {
		t.Errorf("the second time it is %+v, %v; want %+v", twice, err, before)
	}
	return twice.(client.Object)
}

// Discovery has to find the same hostnames whether it reads the objects or what the cache keeps.
func TestTrimKeepsTheHostnames(t *testing.T) {
	t.Parallel()
	host := func(name string) *gatewayv1.Hostname { return new(gatewayv1.Hostname(name)) }
	objects := []client.Object{
		&networkingv1.Ingress{ObjectMeta: full("web"), Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: "b.x.com"}, {Host: ""}, {Host: "a.x.com"}},
			TLS:   []networkingv1.IngressTLS{{Hosts: []string{"a.x.com", "c.x.com"}, SecretName: "tls"}, {}, {Hosts: []string{"*.x.com"}}},
		}},
		&networkingv1.Ingress{ObjectMeta: full("empty")},
		&gatewayv1.HTTPRoute{ObjectMeta: full("route"), Spec: gatewayv1.HTTPRouteSpec{
			Hostnames: []gatewayv1.Hostname{"r.x.com", "q.x.com", "r.x.com"}, Rules: []gatewayv1.HTTPRouteRule{{}},
		}},
		&gatewayv1.HTTPRoute{ObjectMeta: full("inherits")},
		&gatewayv1.Gateway{ObjectMeta: full("gateway"), Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "class", Listeners: []gatewayv1.Listener{{Name: "all"}, {Name: "one", Hostname: host("g.x.com")}, {Hostname: host("h.x.com")}},
		}},
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{networkingv1.AddToScheme, gatewayv1.Install, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	hosts := func(objects []client.Object) []string {
		source := kube.HostSource{
			Reader:         fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(),
			IncludeIngress: true, IncludeHTTPRoutes: true, IncludeGateways: true,
		}
		found, _, err := source.Hosts(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	want := []string{"*.x.com", "a.x.com", "b.x.com", "c.x.com", "g.x.com", "h.x.com", "q.x.com", "r.x.com"}
	if got := hosts(objects); !slices.Equal(got, want) {
		t.Errorf("before: %v, want %v", got, want)
	}
	var trimmed []client.Object
	for _, obj := range objects {
		small := trim(t, obj.DeepCopyObject().(client.Object))
		if small.GetName() != obj.GetName() || small.GetNamespace() != "apps" || small.GetUID() != "uid" ||
			small.GetResourceVersion() != "7" || small.GetGeneration() != 3 {
			t.Errorf("%s is %+v; the watches need its identity and its version", obj.GetName(), small)
		}
		if len(small.GetAnnotations())+len(small.GetLabels())+len(small.GetManagedFields()) > 0 {
			t.Errorf("%s keeps metadata that nothing reads", obj.GetName())
		}
		trimmed = append(trimmed, small)
	}
	if got := hosts(trimmed); !slices.Equal(got, want) {
		t.Errorf("after: %v, want %v", got, want)
	}
}

func TestTrimKeepsWhatIsRead(t *testing.T) {
	t.Parallel()
	namespace := trim(t, &corev1.Namespace{ObjectMeta: full("apps")})
	if namespace.GetLabels()["team"] != "web" || len(namespace.GetAnnotations()) > 0 {
		t.Errorf("the namespace is %+v; discovery selects by its labels, and nothing reads the rest", namespace)
	}

	secret := &corev1.Secret{ObjectMeta: full("tls"), Type: corev1.SecretTypeTLS, Data: map[string][]byte{
		corev1.TLSCertKey: []byte("cert"), corev1.TLSPrivateKeyKey: []byte("key"), "keystore.jks": []byte("large"),
	}}
	secret.Annotations[corev1.LastAppliedConfigAnnotation] = "the key once more"
	secret.Annotations[v1alpha1.AnnotationCovers] = "zone:x.com"
	secret.Labels[v1alpha1.LabelPolicy] = "public"
	secret.CreationTimestamp = metav1.Unix(1700000000, 0)
	small := trim(t, secret).(*corev1.Secret)
	if len(small.Data) != 2 || string(small.Data[corev1.TLSCertKey]) != "cert" || string(small.Data[corev1.TLSPrivateKeyKey]) != "key" {
		t.Errorf("the Secret has %d entries, want the certificate and its key", len(small.Data))
	}
	if len(small.Annotations) != 1 || small.Annotations[v1alpha1.AnnotationCovers] == "" ||
		len(small.Labels) != 1 || small.Labels[v1alpha1.LabelPolicy] == "" ||
		small.Type != corev1.SecretTypeTLS || small.CreationTimestamp.IsZero() {
		t.Errorf("the Secret is %+v", small)
	}

	// Of a Certificate that belongs to somebody else, only the owner matters and whether it is issued.
	controller := func(kind string) []metav1.OwnerReference {
		return []metav1.OwnerReference{{Kind: kind, Name: "owner", Controller: new(true)}}
	}
	foreign := &cmapi.Certificate{ObjectMeta: full("foreign"), Spec: cmapi.CertificateSpec{DNSNames: []string{"a.x.com"}}}
	foreign.OwnerReferences, foreign.CreationTimestamp = controller("Ingress"), metav1.Unix(1700000000, 0)
	foreign.Spec.IssuerRef.Name = "letsencrypt"
	foreign.Status.Conditions = []cmapi.CertificateCondition{{Type: cmapi.CertificateConditionReady, Status: cmmeta.ConditionTrue}}
	got := trim(t, foreign).(*cmapi.Certificate)
	if got.Spec.DNSNames != nil || metav1.GetControllerOf(got) == nil || got.Spec.IssuerRef.Name == "" ||
		len(got.Status.Conditions) != 1 || got.CreationTimestamp.IsZero() {
		t.Errorf("the Certificate of somebody else is %+v", got)
	}
	labelled := &cmapi.Certificate{ObjectMeta: full("labelled"), Spec: foreign.Spec}
	labelled.Labels[v1alpha1.LabelPolicy] = "public"
	owned := &cmapi.Certificate{ObjectMeta: full("owned"), Spec: foreign.Spec}
	owned.OwnerReferences = controller("WildcardCertificatePolicy")

	// The operator writes these back.
	for _, obj := range []client.Object{
		labelled, owned,
		&v1alpha1.WildcardCertificatePolicy{ObjectMeta: full("policy"), Spec: v1alpha1.WildcardCertificatePolicySpec{Zones: []string{"x.com"}}},
		&v1alpha1.KeyVaultCertificateSync{ObjectMeta: full("sync"), Spec: v1alpha1.KeyVaultCertificateSyncSpec{KeyVault: v1alpha1.KeyVaultSpec{Name: "kv"}}},
	} {
		want := obj.DeepCopyObject().(client.Object)
		want.SetManagedFields(nil)
		if got := trim(t, obj); !reflect.DeepEqual(got, want) {
			t.Errorf("%T lost something: %+v", obj, got)
		}
	}
}

// Whoever may create routes must not decide how much memory the operator needs.
func TestTrimMakesALargeIngressSmall(t *testing.T) {
	path := networkingv1.HTTPIngressPath{Path: "/a/long/path", Backend: networkingv1.IngressBackend{
		Service: &networkingv1.IngressServiceBackend{Name: "app"},
	}}
	large := &networkingv1.Ingress{ObjectMeta: full("large")}
	const count = 10_000
	for i := range count {
		large.Spec.Rules = append(large.Spec.Rules, networkingv1.IngressRule{
			Host: fmt.Sprintf("app%d.x.com", i),
			IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{
				Paths: []networkingv1.HTTPIngressPath{path, path, path},
			}},
		})
	}
	small := trim(t, large).(*networkingv1.Ingress)
	if got := len(small.Spec.TLS[0].Hosts); got != count || small.Spec.Rules != nil {
		t.Fatalf("%d hostnames and %d rules are left, want %d and none", got, len(small.Spec.Rules), count)
	}
	allocations := testing.AllocsPerRun(5, func() { _ = small.DeepCopy() })
	if allocations > 20 {
		t.Errorf("it consists of %.0f pieces", allocations)
	}
}

func TestTrimBoundsWhatOneObjectCanCost(t *testing.T) {
	t.Parallel()
	hosts := make([]string, 10_001)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("h%05d.x.com", i)
	}
	ingress := &networkingv1.Ingress{ObjectMeta: full("large"), Spec: networkingv1.IngressSpec{TLS: []networkingv1.IngressTLS{{Hosts: hosts}}}}
	found, tooLarge, err := (&kube.HostSource{Reader: fake.NewClientBuilder().WithObjects(trim(t, ingress)).Build(), IncludeIngress: true}).Hosts(t.Context())
	if err != nil || !slices.Equal(found, hosts[:10_000]) || len(tooLarge) != 1 {
		t.Errorf("%d hostnames count, too large are %v, %v; want the first 10000 of one", len(found), tooLarge, err)
	}

	large := bytes.Repeat([]byte("x"), 1<<20)
	secret := trim(t, &corev1.Secret{ObjectMeta: full("tls"), Type: corev1.SecretTypeTLS, Data: map[string][]byte{
		corev1.TLSCertKey: large, corev1.TLSPrivateKeyKey: []byte("key"),
	}}).(*corev1.Secret)
	if size := cap(secret.Data[corev1.TLSCertKey]); size > 300_000 {
		t.Errorf("the Secret keeps %d bytes", size)
	}
	source := kube.NewSecretSource(fake.NewClientBuilder().WithObjects(secret).Build())
	if _, err := source.Load(t.Context(), app.SecretRef{Namespace: "apps", Name: "tls"}); !errors.Is(err, domain.ErrInvalidSource) ||
		!strings.Contains(err.Error(), "more than 256 KiB") {
		t.Errorf("Load says %v", err)
	}

	// Anybody can use the label. What is left of the object must never be written back.
	labelled := &cmapi.Certificate{ObjectMeta: full("labelled"), Spec: cmapi.CertificateSpec{DNSNames: hosts}}
	labelled.Labels[v1alpha1.LabelPolicy] = "public"
	certificate := trim(t, labelled)
	if raw, err := json.Marshal(certificate); err != nil || len(raw) > 1000 {
		t.Errorf("the Certificate keeps %d bytes, %v", len(raw), err)
	}
	policy := &v1alpha1.WildcardCertificatePolicy{ObjectMeta: metav1.ObjectMeta{Name: "public"}}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := kube.Claim(policy, certificate, "labelled", "zone:x.com", scheme); !errors.Is(err, domain.ErrForeignObject) {
		t.Errorf("Claim says %v", err)
	}

	// The largest one of ours has 100 long names, and the CA can give a reason for each.
	names := make([]string, domain.MaxDNSNamesPerCertificate)
	for i := range names {
		names[i] = fmt.Sprintf("*.%s.n%03d.x.com", strings.Repeat("a.", 118), i)
	}
	ours := &cmapi.Certificate{ObjectMeta: full("ours"), Spec: cmapi.CertificateSpec{DNSNames: names}}
	ours.Labels[v1alpha1.LabelPolicy] = "public"
	for _, kind := range []cmapi.CertificateConditionType{cmapi.CertificateConditionReady, cmapi.CertificateConditionIssuing} {
		ours.Status.Conditions = append(ours.Status.Conditions, cmapi.CertificateCondition{Type: kind, Message: strings.Repeat("ü", 100_000)})
	}
	kept := trim(t, ours).(*cmapi.Certificate)
	if len(kept.Spec.DNSNames) != len(names) || len(kept.Status.Conditions) != 2 {
		t.Errorf("our Certificate keeps %d names and %d conditions", len(kept.Spec.DNSNames), len(kept.Status.Conditions))
	}
	if err := kube.Claim(policy, kept, "ours", "zone:x.com", scheme); err != nil {
		t.Errorf("Claim says %v about ours", err)
	}
}
