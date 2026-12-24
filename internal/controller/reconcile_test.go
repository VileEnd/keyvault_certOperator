package controller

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
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/azure"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

const (
	policyName = "public"
	certsNS    = "certs"
)

// cluster is a fake API server with a policy controller that works on it. What
// needs a real one, such as validation, is tested with envtest.
type cluster struct {
	client.Client
	recorder *events.FakeRecorder
	policies *WildcardCertificatePolicyReconciler
}

func newCluster(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) *cluster {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		clientgoscheme.AddToScheme, cmapi.AddToScheme, gatewayv1.Install, v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{cmapi.SchemeGroupVersion})
	mapper.Add(cmapi.SchemeGroupVersion.WithKind("Certificate"), meta.RESTScopeNamespace)

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithInterceptorFuncs(funcs).
		WithStatusSubresource(&v1alpha1.WildcardCertificatePolicy{}, &v1alpha1.KeyVaultCertificateSync{}, &cmapi.Certificate{}).Build()
	recorder := events.NewFakeRecorder(100)
	return &cluster{Client: c, recorder: recorder, policies: &WildcardCertificatePolicyReconciler{
		Client: c, Scheme: scheme, Recorder: recorder, Clock: fixedClock{},
		Certificates: kube.NewCertificateWriter(c, mapper),
	}}
}

// pass runs the policy controller once.
func (c *cluster) pass(t *testing.T) (*v1alpha1.WildcardCertificatePolicy, ctrl.Result, error) {
	t.Helper()
	key := client.ObjectKey{Name: policyName}
	result, err := c.policies.Reconcile(t.Context(), ctrl.Request{NamespacedName: key})

	var policy v1alpha1.WildcardCertificatePolicy
	if getErr := c.Get(t.Context(), key, &policy); getErr != nil {
		t.Fatal(getErr)
	}
	return &policy, result, err
}

// exists reports whether the generated Certificate and its sync are there.
func (c *cluster) exists(t *testing.T, name string) (certificate, sync bool) {
	t.Helper()
	found := func(obj client.Object) bool {
		err := c.Get(t.Context(), client.ObjectKey{Namespace: certsNS, Name: name}, obj)
		if client.IgnoreNotFound(err) != nil {
			t.Fatal(err)
		}
		return err == nil
	}
	return found(&cmapi.Certificate{}), found(&v1alpha1.KeyVaultCertificateSync{})
}

// recorded returns the events so far and forgets them.
func (c *cluster) recorded() []string {
	var out []string
	for {
		select {
		case event := <-c.recorder.Events:
			out = append(out, event)
		default:
			return out
		}
	}
}

func testPolicy(zones ...string) *v1alpha1.WildcardCertificatePolicy {
	return &v1alpha1.WildcardCertificatePolicy{
		ObjectMeta: metav1.ObjectMeta{Name: policyName, UID: "policy-uid", Generation: 1},
		Spec: v1alpha1.WildcardCertificatePolicySpec{
			Zones:                zones,
			MaxCertificates:      10,
			Grouping:             v1alpha1.GroupingPerZone,
			IssuerRef:            v1alpha1.IssuerReference{Name: "letsencrypt", Kind: "ClusterIssuer", Group: "cert-manager.io"},
			CertificateNamespace: certsNS,
			KeyVault:             v1alpha1.KeyVaultSpec{Name: "my-vault"},
			OrphanPolicy:         v1alpha1.OrphanRetain,
		},
	}
}

func routes(hosts ...string) *networkingv1.Ingress {
	ingress := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web"}}
	for _, host := range hosts {
		ingress.Spec.Rules = append(ingress.Spec.Rules, networkingv1.IngressRule{Host: host})
	}
	return ingress
}

// issuedMeta is the metadata of a resource that the policy generated.
func issuedMeta(name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: certsNS, Name: name, Labels: map[string]string{
		v1alpha1.LabelPolicy: policyName, v1alpha1.LabelCertificate: name,
	}}
}

// issued returns what an earlier pass generated and what is now in Key Vault.
func issued(name string, dnsNames ...string) []client.Object {
	return []client.Object{
		&cmapi.Certificate{ObjectMeta: issuedMeta(name), Spec: cmapi.CertificateSpec{DNSNames: dnsNames}},
		&v1alpha1.KeyVaultCertificateSync{
			ObjectMeta: issuedMeta(name),
			Status:     v1alpha1.KeyVaultCertificateSyncStatus{DNSNames: dnsNames},
		},
	}
}

// issue does the work of cert-manager and of the sync controller for everything that
// the policy asks for.
func (c *cluster) issue(t *testing.T) {
	t.Helper()
	ca := testutil.NewRootCA(t, "ca")
	var certs cmapi.CertificateList
	if err := c.List(t.Context(), &certs); err != nil {
		t.Fatal(err)
	}
	for _, cert := range certs.Items {
		leaf := ca.Issue(t, testutil.LeafOptions{DNSNames: cert.Spec.DNSNames, KeyType: testutil.ECDSAP256})
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: cert.Namespace, Name: cert.Spec.SecretName}}
		_, err := controllerutil.CreateOrUpdate(t.Context(), c.Client, secret, func() error {
			secret.Labels, secret.Annotations = cert.Spec.SecretTemplate.Labels, cert.Spec.SecretTemplate.Annotations
			secret.Data = map[string][]byte{corev1.TLSCertKey: leaf.CertPEM(t)}
			return nil
		})
		var sync v1alpha1.KeyVaultCertificateSync
		if err = errors.Join(err, c.Get(t.Context(), client.ObjectKeyFromObject(&cert), &sync)); err != nil {
			t.Fatal(err)
		}
		sync.Status.DNSNames = cert.Spec.DNSNames
		if err := c.Status().Update(t.Context(), &sync); err != nil {
			t.Fatal(err)
		}
	}
}

// route replaces the hostnames that something in the cluster routes, and runs the
// policy controller.
func (c *cluster) route(t *testing.T, hosts ...string) *v1alpha1.WildcardCertificatePolicy {
	t.Helper()
	ingress := routes()
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(ingress), ingress); err != nil {
		t.Fatal(err)
	}
	ingress.Spec = routes(hosts...).Spec
	if err := c.Update(t.Context(), ingress); err != nil {
		t.Fatal(err)
	}
	policy, _, err := c.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// asksFor returns the names that a Certificate asks for, or nil if there is none.
func (c *cluster) asksFor(t *testing.T, name string) []string {
	t.Helper()
	var cert cmapi.Certificate
	err := c.Get(t.Context(), client.ObjectKey{Namespace: certsNS, Name: name}, &cert)
	if client.IgnoreNotFound(err) != nil {
		t.Fatal(err)
	}
	return cert.Spec.DNSNames
}

func ready(policy *v1alpha1.WildcardCertificatePolicy) metav1.Condition {
	if condition := meta.FindStatusCondition(policy.Status.Conditions, v1alpha1.ConditionReady); condition != nil {
		return *condition
	}
	return metav1.Condition{}
}

// One certificate that cannot be created used to end the pass, so the ones that
// come after it in the alphabet were never created or changed again.
func TestOneFailingCertificateDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()

	refused := errors.New("the webhook says no")
	refuse := interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if _, ok := obj.(*cmapi.Certificate); ok && obj.GetName() == "wildcard-a-com" {
			return refused
		}
		return c.Create(ctx, obj, opts...)
	}}
	// Somebody made this one by hand.
	foreign := &cmapi.Certificate{
		ObjectMeta: metav1.ObjectMeta{Namespace: certsNS, Name: "wildcard-b-com"},
		Spec:       cmapi.CertificateSpec{DNSNames: []string{"by-hand.b.com"}},
	}

	tests := []struct {
		name    string
		funcs   interceptor.Funcs
		objects []client.Object
		message []string
		retried bool
	}{
		{"refused by the API server", refuse, nil, []string{"wildcard-a-com", refused.Error()}, true},
		// It stays somebody else's, however often this is tried.
		{"somebody else's", interceptor.Funcs{}, []client.Object{foreign.DeepCopy()}, []string{
			"wildcard-b-com", "kubectl label certificate.cert-manager.io/wildcard-b-com -n certs certsync.vileend.io/policy=public --overwrite",
		}, false},
		{"both", refuse, []client.Object{foreign.DeepCopy()}, []string{"wildcard-a-com", "; ", "wildcard-b-com"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prunes := testPolicy("a.com", "b.com", "c.com", "d.com")
			prunes.Spec.OrphanPolicy = v1alpha1.OrphanPrune
			c := newCluster(t, tc.funcs, slices.Concat(tc.objects, issued("wildcard-d-com", "*.d.com"),
				[]client.Object{prunes, routes("www.a.com", "www.b.com", "www.c.com")})...)
			policy, result, err := c.pass(t)

			if certificate, sync := c.exists(t, "wildcard-c-com"); !certificate || !sync {
				t.Errorf("wildcard-c-com: Certificate %v, sync %v; want both", certificate, sync)
			}
			if certificate, sync := c.exists(t, "wildcard-d-com"); certificate || sync {
				t.Errorf("wildcard-d-com: Certificate %v, sync %v; want both pruned, nothing needs them", certificate, sync)
			}
			if tc.funcs.Create != nil {
				if certificate, sync := c.exists(t, "wildcard-a-com"); certificate || sync {
					t.Errorf("wildcard-a-com: Certificate %v, sync %v; want none, as there is nothing to sync", certificate, sync)
				}
			}
			if len(tc.objects) > 0 {
				var got cmapi.Certificate
				if err := c.Get(t.Context(), client.ObjectKeyFromObject(foreign), &got); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(got.Spec.DNSNames, foreign.Spec.DNSNames) || len(got.Labels) != 0 || len(got.OwnerReferences) != 0 {
					t.Errorf("somebody else's Certificate was changed: %+v", got)
				}
			}

			condition := ready(policy)
			if condition.Status != metav1.ConditionFalse || condition.Reason != ReasonIssuanceFailed {
				t.Errorf("Ready = %+v, want False because of %s", condition, ReasonIssuanceFailed)
			}
			for _, part := range tc.message {
				if !strings.Contains(condition.Message, part) {
					t.Errorf("message = %q, want it to contain %q", condition.Message, part)
				}
			}
			if policy.Status.RequiredCertificateCount != 3 {
				t.Errorf("requiredCertificateCount = %d, want 3", policy.Status.RequiredCertificateCount)
			}
			pending := meta.FindStatusCondition(policy.Status.Conditions, v1alpha1.ConditionCertificatesReady)
			if pending == nil || !strings.HasPrefix(pending.Message, "3 of 3 certificate(s) not ready, first wildcard-a-com: ") {
				t.Errorf("CertificatesReady = %+v, want it to count all three", pending)
			}
			if tc.retried != (err != nil) || tc.retried == (result.RequeueAfter > 0) {
				t.Errorf("Reconcile() = %+v, %v; want a retry with backoff: %v", result, err, tc.retried)
			}
			if got := c.recorded(); len(got) != 1 || !strings.HasPrefix(got[0], "Warning IssuanceFailed ") {
				t.Errorf("events = %q, want one that says IssuanceFailed", got)
			}
		})
	}
}

func TestPruningGoesOnAfterAFailure(t *testing.T) {
	t.Parallel()
	refused := errors.New("the webhook says no")
	c := newCluster(t, interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if obj.GetName() == "wildcard-a-com" {
				return refused
			}
			return c.Delete(ctx, obj, opts...)
		},
	}, slices.Concat(issued("wildcard-a-com", "*.a.com"), issued("wildcard-b-com", "*.b.com"), issued("wildcard-c-com", "*.c.com"),
		[]client.Object{testPolicy("a.com", "b.com", "c.com"), routes("www.c.com")})...)

	retained, _, err := c.pass(t)
	if err != nil || ready(retained).Status != metav1.ConditionTrue || !strings.Contains(ready(retained).Message, "2 no longer required and retained") {
		t.Fatalf("under Retain: Ready = %+v, %v", ready(retained), err)
	}

	retained.Spec.OrphanPolicy = v1alpha1.OrphanPrune
	if err := c.Update(t.Context(), retained); err != nil {
		t.Fatal(err)
	}
	policy, _, err := c.pass(t)
	if err == nil {
		t.Error("Reconcile() succeeded, want a retry with backoff")
	}
	if condition := ready(policy); condition.Reason != ReasonPruneFailed || !strings.Contains(condition.Message, refused.Error()) {
		t.Errorf("Ready = %+v, want %s with the error", condition, ReasonPruneFailed)
	}
	for name, want := range map[string]bool{"wildcard-a-com": true, "wildcard-b-com": false, "wildcard-c-com": true} {
		if certificate, sync := c.exists(t, name); certificate != want || sync != want {
			t.Errorf("%s: Certificate %v, sync %v; want %v", name, certificate, sync, want)
		}
	}
}

// When two zones become one, the certificate of the first goes on for both, and the
// other is not planned any more. A listener still uses it, so it goes only once Key
// Vault has its names on the first.
func TestAnOrphanStaysUntilItsReplacementIsInKeyVault(t *testing.T) {
	t.Parallel()
	policy := testPolicy("x.com")
	policy.Spec.OrphanPolicy = v1alpha1.OrphanPrune
	c := newCluster(t, interceptor.Funcs{}, slices.Concat(
		issued("wildcard-a-x-com", "*.a.x.com"), issued("wildcard-b-x-com", "*.b.x.com"),
		[]client.Object{policy, routes("www.a.x.com", "www.b.x.com")})...)

	got, _, err := c.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	if certificate, sync := c.exists(t, "wildcard-b-x-com"); !certificate || !sync {
		t.Fatalf("Certificate %v, sync %v; want both to stay, the new certificate is not issued yet", certificate, sync)
	}
	if condition := ready(got); condition.Status != metav1.ConditionTrue || !strings.Contains(condition.Message, "1 no longer planned, but kept until") {
		t.Errorf("Ready = %+v, want True and a word about the one that stays", condition)
	}

	var replacement v1alpha1.KeyVaultCertificateSync
	if err := c.Get(t.Context(), client.ObjectKey{Namespace: certsNS, Name: "wildcard-a-x-com"}, &replacement); err != nil {
		t.Fatal(err)
	}
	replacement.Status.DNSNames = []string{"*.a.x.com", "*.b.x.com"}
	if err := c.Status().Update(t.Context(), &replacement); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.pass(t); err != nil {
		t.Fatal(err)
	}
	if certificate, sync := c.exists(t, "wildcard-b-x-com"); certificate || sync {
		t.Errorf("Certificate %v, sync %v; want both pruned now", certificate, sync)
	}
}

// Taking a name off a certificate has it issued again at once, and the listener
// that serves the name breaks with the next renewal.
func TestANameInUseStaysOnTheCertificate(t *testing.T) {
	t.Parallel()
	c := newCluster(t, interceptor.Funcs{}, append(issued("wildcard-x-com", "*.old.x.com", "*.x.com"),
		testPolicy("x.com"), routes("www.x.com"))...)

	policy, _, err := c.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	var cert cmapi.Certificate
	if err := c.Get(t.Context(), client.ObjectKey{Namespace: certsNS, Name: "wildcard-x-com"}, &cert); err != nil {
		t.Fatal(err)
	}
	if want := []string{"*.old.x.com", "*.x.com"}; !slices.Equal(cert.Spec.DNSNames, want) {
		t.Errorf("the Certificate asks for %v, want %v", cert.Spec.DNSNames, want)
	}

	required := policy.Status.RequiredCertificates
	if len(required) != 1 || !slices.Equal(required[0].DNSNames, []string{"*.x.com"}) || !slices.Equal(required[0].KeptNames, []string{"*.old.x.com"}) {
		t.Errorf("requiredCertificates = %+v, want *.x.com required and *.old.x.com kept", required)
	}
	listeners := policy.Status.ApplicationGateway.Listeners
	if len(listeners) != 1 || !slices.Equal(listeners[0].Hostnames, []string{"*.x.com"}) {
		t.Errorf("listeners = %+v, want one for *.x.com only", listeners)
	}
}

// Shortly before its renewal a certificate loses the names nobody routes any more,
// but not on the word of a pass that may have missed them.
func TestANameLeavesOnlyAfterACompletePass(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		discovery *v1alpha1.DiscoverySpec
		want      []string
	}{
		{"complete", nil, []string{"*.x.com"}},
		{"a source is missing", &v1alpha1.DiscoverySpec{Gateways: new(true)}, []string{"*.old.x.com", "*.x.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := testPolicy("x.com")
			policy.Spec.Discovery = tc.discovery
			objects := issued("wildcard-x-com", "*.old.x.com", "*.x.com")
			cert := objects[0].(*cmapi.Certificate)
			cert.Status.RenewalTime = &metav1.Time{Time: fixedClock{}.Now().Add(time.Minute)}
			c := newCluster(t, interceptor.Funcs{}, append(objects, policy, routes("www.x.com"))...)

			if _, _, err := c.pass(t); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(cert), cert); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(cert.Spec.DNSNames, tc.want) {
				t.Errorf("the Certificate asks for %v, want %v", cert.Spec.DNSNames, tc.want)
			}
		})
	}
}

func TestAFailedPassSaysWhatFailedAndKeepsTheList(t *testing.T) {
	t.Parallel()
	down := errors.New("the API server is down")
	for _, refused := range []client.ObjectList{&networkingv1.IngressList{}, &cmapi.CertificateList{}} {
		fails := false
		c := newCluster(t, interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if fails && reflect.TypeOf(list) == reflect.TypeOf(refused) {
					return down
				}
				return c.List(ctx, list, opts...)
			},
		}, testPolicy("x.com"), routes("www.x.com"))
		before, _, err := c.pass(t)
		if err != nil {
			t.Fatal(err)
		}

		fails = true
		after, _, err := c.pass(t)
		if !errors.Is(err, down) {
			t.Errorf("%T: Reconcile() = %v, want a retry with backoff", refused, err)
		}
		if condition := ready(after); condition.Status != metav1.ConditionFalse || condition.Reason != ReasonDiscoveryFailed ||
			!strings.Contains(condition.Message, down.Error()) {
			t.Errorf("%T: Ready = %+v, want False because of %s", refused, condition, ReasonDiscoveryFailed)
		}
		if !meta.IsStatusConditionFalse(after.Status.Conditions, v1alpha1.ConditionDiscovered) {
			t.Errorf("%T: conditions = %+v, want Discovered=False", refused, after.Status.Conditions)
		}
		if !slices.EqualFunc(after.Status.RequiredCertificates, before.Status.RequiredCertificates, samePlanned) {
			t.Errorf("%T: requiredCertificates = %+v, want them as they were", refused, after.Status.RequiredCertificates)
		}
	}
}

// Each setting has to reach the plan. The limit and the selector also bound what
// somebody who may create an Ingress can have issued.
func TestEverySettingOfAPolicyCounts(t *testing.T) {
	t.Parallel()
	hostname := gatewayv1.Hostname("www.gateway.com")
	for _, tc := range []struct {
		name   string
		change func(*v1alpha1.WildcardCertificatePolicySpec)
		want   []string
	}{
		{"defaults", func(*v1alpha1.WildcardCertificatePolicySpec) {},
			[]string{"*.gateway.com", "*.route.com", "*.sub.x.com *.x.com"}},
		{"maxCertificates", func(s *v1alpha1.WildcardCertificatePolicySpec) { s.MaxCertificates = 1 },
			[]string{"*.gateway.com"}},
		{"grouping", func(s *v1alpha1.WildcardCertificatePolicySpec) { s.Grouping = v1alpha1.GroupingPerWildcard },
			[]string{"*.gateway.com", "*.route.com", "*.sub.x.com", "*.x.com"}},
		{"issueZoneWildcards", func(s *v1alpha1.WildcardCertificatePolicySpec) {
			s.Zones, s.IssueZoneWildcards = []string{"z.com"}, true
		},
			[]string{"*.z.com"}},
		{"ingress", func(s *v1alpha1.WildcardCertificatePolicySpec) {
			s.Discovery = &v1alpha1.DiscoverySpec{Ingress: new(false)}
		},
			[]string{"*.gateway.com", "*.route.com"}},
		{"httpRoutes", func(s *v1alpha1.WildcardCertificatePolicySpec) {
			s.Discovery = &v1alpha1.DiscoverySpec{HTTPRoutes: new(false)}
		},
			[]string{"*.gateway.com", "*.sub.x.com *.x.com"}},
		{"gateways", func(s *v1alpha1.WildcardCertificatePolicySpec) {
			s.Discovery = &v1alpha1.DiscoverySpec{Gateways: new(false)}
		},
			[]string{"*.route.com", "*.sub.x.com *.x.com"}},
		{"namespaceSelector", func(s *v1alpha1.WildcardCertificatePolicySpec) {
			s.Discovery = &v1alpha1.DiscoverySpec{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "public"}}}
		}, []string{"*.route.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := testPolicy("x.com", "gateway.com", "route.com")
			tc.change(&policy.Spec)
			c := newCluster(t, interceptor.Funcs{}, policy, routes("www.x.com", "www.sub.x.com"),
				&gatewayv1.Gateway{
					ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web"},
					Spec:       gatewayv1.GatewaySpec{Listeners: []gatewayv1.Listener{{Hostname: &hostname}}},
				},
				&gatewayv1.HTTPRoute{
					ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
					Spec:       gatewayv1.HTTPRouteSpec{Hostnames: []gatewayv1.Hostname{"www.route.com"}},
				},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: map[string]string{"tier": "public"}}})
			c.policies.HTTPRoutesAvailable, c.policies.GatewaysAvailable = true, true

			got, result, err := c.pass(t)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, cert := range got.Status.RequiredCertificates {
				names = append(names, strings.Join(cert.DNSNames, " "))
			}
			slices.Sort(names)
			if !slices.Equal(names, tc.want) {
				t.Errorf("certificates for %q, want %q", names, tc.want)
			}
			if result.RequeueAfter <= 0 {
				t.Error("no later pass, so names would never leave and orphans would never be pruned")
			}
		})
	}
}

// Somebody who edits a label at the wrong moment must not cost the pass its result.
func TestALostStatusIsWrittenAgain(t *testing.T) {
	t.Parallel()
	kind := schema.GroupResource{Resource: "wildcardcertificatepolicies"}
	conflict := apierrors.NewConflict(kind, policyName, errors.New("changed meanwhile"))
	for _, tc := range []struct{ answer, want error }{{apierrors.NewNotFound(kind, policyName), nil}, {conflict, conflict}} {
		c := newCluster(t, interceptor.Funcs{
			SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
				return tc.answer
			},
		}, testPolicy("x.com"), routes("www.x.com"))
		if _, _, err := c.pass(t); !errors.Is(err, tc.want) {
			t.Errorf("%v: Reconcile() = %v, want %v", tc.answer, err, tc.want)
		}
	}
}

// Issuing costs rate limit, so a policy that cannot work issues nothing.
func TestAnInvalidPolicyIssuesNothing(t *testing.T) {
	t.Parallel()
	for name, spoil := range map[string]func(*v1alpha1.WildcardCertificatePolicySpec){
		"a vault that is not on the list":             func(s *v1alpha1.WildcardCertificatePolicySpec) { s.KeyVault.Name = "another-vault" },
		"a vault with the same name in another cloud": func(s *v1alpha1.WildcardCertificatePolicySpec) { s.KeyVault.Cloud = string(azure.CloudChina) },
		"a selector without values": func(s *v1alpha1.WildcardCertificatePolicySpec) {
			s.Discovery = &v1alpha1.DiscoverySpec{NamespaceSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: metav1.LabelSelectorOpIn}},
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			policy := testPolicy("x.com")
			spoil(&policy.Spec)
			c := newCluster(t, interceptor.Funcs{}, policy, routes("www.x.com"))
			c.policies.AllowedVaults = domain.VaultAllowlist{"https://my-vault.vault.azure.net"}

			got, result, err := c.pass(t)
			if err != nil || result.RequeueAfter <= 0 || ready(got).Reason != ReasonConfigInvalid {
				t.Errorf("Ready = %+v, %+v, %v; want %s and a later pass", ready(got), result, err, ReasonConfigInvalid)
			}
			if certificate, sync := c.exists(t, "wildcard-x-com"); certificate || sync {
				t.Errorf("Certificate %v, sync %v; want none", certificate, sync)
			}
		})
	}
}

// Key Vault gets what is in the Secret that a sync names, so another one's spec stays.
func TestASyncThatSomebodyElseMadeIsLeftAlone(t *testing.T) {
	t.Parallel()
	foreign := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: certsNS, Name: "wildcard-x-com"}}
	foreign.Spec.Source.SecretRef.Name = "by-hand"
	c := newCluster(t, interceptor.Funcs{}, foreign, testPolicy("x.com"), routes("www.x.com"))

	policy, _, err := c.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(foreign), foreign); err != nil {
		t.Fatal(err)
	}
	if foreign.Spec.Source.SecretRef.Name != "by-hand" || len(foreign.OwnerReferences) != 0 {
		t.Errorf("somebody else's sync was changed: %+v", foreign)
	}
	if condition := ready(policy); condition.Reason != ReasonIssuanceFailed ||
		!strings.Contains(condition.Message, "kubectl label keyvaultcertificatesync.certsync.vileend.io/wildcard-x-com ") {
		t.Errorf("Ready = %+v, want %s and what to do", condition, ReasonIssuanceFailed)
	}
}

// Terraform may take the listeners from status. Whatever makes a pass doubtful,
// they have to be the same after it.
func TestADoubtfulPassChangesNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(*v1alpha1.WildcardCertificatePolicy, *networkingv1.Ingress)
		reason string
	}{
		{"a source is missing", func(policy *v1alpha1.WildcardCertificatePolicy, ingress *networkingv1.Ingress) {
			policy.Spec.Discovery = &v1alpha1.DiscoverySpec{Gateways: new(true)}
			ingress.Spec.Rules = routes("www.x.com").Spec.Rules
		}, "discovery.gateways is enabled"},
		{"another source is missing", func(policy *v1alpha1.WildcardCertificatePolicy, ingress *networkingv1.Ingress) {
			policy.Spec.Discovery = &v1alpha1.DiscoverySpec{HTTPRoutes: new(true)}
			ingress.Spec.Rules = routes("www.x.com").Spec.Rules
		}, "discovery.httpRoutes is enabled"},
		{"nothing is routed", func(_ *v1alpha1.WildcardCertificatePolicy, ingress *networkingv1.Ingress) {
			ingress.Spec.Rules = nil
		}, "planned no certificates at all"},
		{"nothing is routed, but every zone has its wildcard", func(policy *v1alpha1.WildcardCertificatePolicy, ingress *networkingv1.Ingress) {
			policy.Spec.IssueZoneWildcards = true
			ingress.Spec.Rules = nil
		}, "found no hostnames at all"},
	}
	for _, tc := range tests {
		for _, orphans := range []v1alpha1.OrphanPolicy{v1alpha1.OrphanRetain, v1alpha1.OrphanPrune} {
			t.Run(tc.name+", "+string(orphans), func(t *testing.T) {
				t.Parallel()
				policy, ingress := testPolicy("x.com", "y.com"), routes("www.x.com", "www.sub.x.com", "www.y.com")
				policy.Spec.OrphanPolicy = orphans
				c := newCluster(t, interceptor.Funcs{}, slices.Concat(issued("wildcard-x-com", "*.sub.x.com", "*.x.com"),
					issued("wildcard-y-com", "*.y.com"), []client.Object{policy, ingress})...)

				before, _, err := c.pass(t)
				if err != nil || before.Status.RequiredCertificateCount != 2 {
					t.Fatalf("first pass: %d certificates, %v; want 2", before.Status.RequiredCertificateCount, err)
				}

				changed := before.DeepCopy()
				if err := c.Get(t.Context(), client.ObjectKeyFromObject(ingress), ingress); err != nil {
					t.Fatal(err)
				}
				tc.change(changed, ingress)
				for _, obj := range []client.Object{changed, ingress} {
					if err := c.Update(t.Context(), obj); err != nil {
						t.Fatal(err)
					}
				}
				after, _, err := c.pass(t)
				if err != nil {
					t.Fatal(err)
				}

				if !slices.EqualFunc(after.Status.RequiredCertificates, before.Status.RequiredCertificates, samePlanned) {
					t.Errorf("requiredCertificates =\n%+v\nwant\n%+v", after.Status.RequiredCertificates, before.Status.RequiredCertificates)
				}
				if !slices.EqualFunc(after.Status.ApplicationGateway.Listeners, before.Status.ApplicationGateway.Listeners,
					func(a, b v1alpha1.ListenerGuidance) bool {
						return slices.Equal(a.Hostnames, b.Hostnames) && a.KeyVaultSecretID == b.KeyVaultSecretID
					}) {
					t.Errorf("listeners =\n%+v\nwant\n%+v", after.Status.ApplicationGateway.Listeners, before.Status.ApplicationGateway.Listeners)
				}
				discovered := meta.FindStatusCondition(after.Status.Conditions, v1alpha1.ConditionDiscovered)
				if discovered.Status != metav1.ConditionFalse || !strings.Contains(discovered.Message, tc.reason) {
					t.Errorf("Discovered = %+v, want False because %q", discovered, tc.reason)
				}
				// Under Retain nothing would have been deleted anyway, and neither if both
				// certificates are still planned.
				wantReady := metav1.ConditionTrue
				if orphans == v1alpha1.OrphanPrune && !changed.Spec.IssueZoneWildcards {
					wantReady = metav1.ConditionFalse
				}
				if condition := ready(after); condition.Status != wantReady {
					t.Errorf("Ready = %+v, want %s", condition, wantReady)
				}
				for _, name := range []string{"wildcard-x-com", "wildcard-y-com"} {
					if certificate, sync := c.exists(t, name); !certificate || !sync {
						t.Errorf("%s: Certificate %v, sync %v; want both", name, certificate, sync)
					}
				}
			})
		}
	}
}

// issueZoneWildcards plans the wildcard of every zone, whatever is routed. It says
// nothing about any other name.
func TestZoneWildcardsDoNotVouchForOtherNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, orphan, dnsName string
		stays                 bool
	}{
		{"its route may have been missed", "wildcard-sub-x-com", "*.sub.x.com", true},
		{"its zone was removed", "wildcard-y-com", "*.y.com", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := testPolicy("x.com")
			policy.Spec.IssueZoneWildcards, policy.Spec.OrphanPolicy = true, v1alpha1.OrphanPrune
			c := newCluster(t, interceptor.Funcs{},
				slices.Concat(issued("wildcard-x-com", "*.x.com"), issued(tc.orphan, tc.dnsName), []client.Object{policy})...)

			got, _, err := c.pass(t)
			if err != nil {
				t.Fatal(err)
			}
			if certificate, sync := c.exists(t, tc.orphan); certificate != tc.stays || sync != tc.stays {
				t.Errorf("Certificate %v, sync %v; want both %v", certificate, sync, tc.stays)
			}
			if condition := ready(got); (condition.Status == metav1.ConditionFalse) != tc.stays {
				t.Errorf("Ready = %+v, want False only while something was kept", condition)
			}
		})
	}
}

// Application Gateway refuses a second listener with the same hostname. While discovery
// is in doubt, the old certificate for one stays in the list next to the new one.
func TestADoubtfulPassListsEachHostnameOnce(t *testing.T) {
	t.Parallel()
	policy, ingress := testPolicy("x.com"), routes("www.b.x.com")
	policy.Spec.Discovery = &v1alpha1.DiscoverySpec{Gateways: new(true)}
	c := newCluster(t, interceptor.Funcs{}, policy, ingress)
	if _, _, err := c.pass(t); err != nil {
		t.Fatal(err)
	}

	if err := c.Get(t.Context(), client.ObjectKeyFromObject(ingress), ingress); err != nil {
		t.Fatal(err)
	}
	ingress.Spec.Rules = routes("www.a.x.com", "www.b.x.com").Spec.Rules
	if err := c.Update(t.Context(), ingress); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, _, err := c.pass(t)
		if err != nil {
			t.Fatal(err)
		}
		listed := map[string][]string{}
		for _, listener := range got.Status.ApplicationGateway.Listeners {
			for _, name := range listener.Hostnames {
				listed[name] = append(listed[name], listener.KeyVaultSecretID)
			}
		}
		if len(listed) != 2 || len(listed["*.a.x.com"]) != 1 ||
			!slices.Equal(listed["*.b.x.com"], []string{"https://my-vault.vault.azure.net/secrets/wildcard-b-x-com"}) {
			t.Errorf("listeners = %v, want each hostname once, and *.b.x.com where it was", listed)
		}
		if got.Status.ApplicationGateway.ListenerCount != int32(len(got.Status.ApplicationGateway.Listeners)) {
			t.Errorf("listenerCount = %d for %+v", got.Status.ApplicationGateway.ListenerCount, got.Status.ApplicationGateway.Listeners)
		}
	}
}

func samePlanned(a, b v1alpha1.PlannedCertificate) bool {
	return a.Name == b.Name && slices.Equal(a.DNSNames, b.DNSNames) && slices.Equal(a.KeptNames, b.KeptNames)
}

// Versions before 0.4.0 do not write down what a certificate is for. The first pass
// after them adds that and nothing else, because anything else could have the
// certificate issued or imported again, or take it away from its listener.
func TestTheFirstPassAfterAnUpgradeOnlyAddsTheAnnotation(t *testing.T) {
	t.Parallel()
	c := newCluster(t, interceptor.Funcs{}, testPolicy("x.com"), routes("app.b.x.com"))
	if _, _, err := c.pass(t); err != nil {
		t.Fatal(err)
	}
	key := client.ObjectKey{Namespace: certsNS, Name: "wildcard-b-x-com"}
	objects := func() (cert cmapi.Certificate, sync v1alpha1.KeyVaultCertificateSync) {
		if err := errors.Join(c.Get(t.Context(), key, &cert), c.Get(t.Context(), key, &sync)); err != nil {
			t.Fatal(err)
		}
		return cert, sync
	}
	annotated := map[string]string{"certsync.vileend.io/covers": "zone:x.com"}
	cert, sync := objects()
	if !maps.Equal(cert.Annotations, annotated) || !maps.Equal(sync.Annotations, annotated) {
		t.Fatalf("annotations = %v and %v, want %v", cert.Annotations, sync.Annotations, annotated)
	}
	cert.Annotations, cert.Spec.SecretTemplate.Annotations, sync.Annotations = nil, nil, nil
	if err := errors.Join(c.Update(t.Context(), &cert), c.Update(t.Context(), &sync)); err != nil {
		t.Fatal(err)
	}

	if _, _, err := c.pass(t); err != nil {
		t.Fatal(err)
	}
	certAfter, syncAfter := objects()
	for _, obj := range []client.Object{&cert, &sync, &certAfter, &syncAfter} {
		obj.SetResourceVersion("")
	}
	cert.Annotations, cert.Spec.SecretTemplate.Annotations, sync.Annotations = annotated, annotated, annotated
	if !reflect.DeepEqual(certAfter, cert) || !reflect.DeepEqual(syncAfter, sync) {
		t.Errorf("after the first pass:\n%+v\n%+v\nwant only the annotation added to\n%+v\n%+v", certAfter, syncAfter, cert, sync)
	}

	// From here on the name stays, also when a hostname appears that sorts first.
	policy := c.route(t, "app.b.x.com", "app.a.x.com", "app.x.com")
	cert, _ = objects()
	if want := []string{"*.a.x.com", "*.b.x.com", "*.x.com"}; !slices.Equal(cert.Spec.DNSNames, want) {
		t.Errorf("dnsNames = %v, want %v", cert.Spec.DNSNames, want)
	}
	if listeners := policy.Status.ApplicationGateway.Listeners; len(listeners) != 1 ||
		!strings.HasSuffix(listeners[0].KeyVaultSecretID, "/secrets/wildcard-b-x-com") {
		t.Errorf("listeners = %+v, want one with the certificate it already has", listeners)
	}
}

// A pruned certificate is still in Key Vault, and a listener may still use it. So
// nothing else gets its name, and when its hostname is back, it has that name again.
func TestAPrunedCertificateKeepsItsName(t *testing.T) {
	t.Parallel()
	policy := testPolicy("foo.example.com", "foo-example.com", "other.com")
	policy.Spec.OrphanPolicy = v1alpha1.OrphanPrune
	c := newCluster(t, interceptor.Funcs{}, policy, routes())
	const name, bystander = "wildcard-b-foo-example-com", "www.other.com"

	c.route(t, bystander, "app.b.foo.example.com")
	if got := c.asksFor(t, name); !slices.Equal(got, []string{"*.b.foo.example.com"}) {
		t.Fatalf("%s asks for %v", name, got)
	}
	c.issue(t)
	c.route(t, bystander)
	if certificate, sync := c.exists(t, name); certificate || sync {
		t.Fatalf("Certificate %v, sync %v; want both pruned", certificate, sync)
	}

	c.route(t, bystander, "app.b.foo-example.com")
	if got := c.asksFor(t, name); got != nil {
		t.Errorf("%s went to a certificate for %v", name, got)
	}
	// Without the pruned one it would now be named after the first hostname.
	c.route(t, bystander, "app.b.foo-example.com", "app.a.foo.example.com", "app.b.foo.example.com")
	if got, want := c.asksFor(t, name), []string{"*.a.foo.example.com", "*.b.foo.example.com"}; !slices.Equal(got, want) {
		t.Errorf("%s asks for %v, want %v", name, got, want)
	}
}

// The cache leaves out some hostnames of an Ingress with very many. They are still routed, so
// their certificates stay, whatever the policy says about orphans.
func TestALargeIngressPrunesNothing(t *testing.T) {
	t.Parallel()
	policy := testPolicy("a.com", "b.com")
	policy.Spec.OrphanPolicy = v1alpha1.OrphanPrune
	c := newCluster(t, interceptor.Funcs{}, policy, routes())
	c.route(t, "www.a.com", "www.b.com")
	c.issue(t)

	large := routes("www.b.com")
	for i := range 10_001 {
		large.Spec.Rules = append(large.Spec.Rules, networkingv1.IngressRule{Host: fmt.Sprintf("h%05d.a.com", i)})
	}
	trimmed, err := kube.Trim(large)
	if err != nil {
		t.Fatal(err)
	}
	cached := trimmed.(*networkingv1.Ingress)
	if err := errors.Join(c.Delete(t.Context(), routes()), c.Create(t.Context(), cached)); err != nil {
		t.Fatal(err)
	}
	got, _, err := c.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	if certificate, sync := c.exists(t, "wildcard-b-com"); !certificate || !sync {
		t.Errorf("Certificate %v, sync %v; want both", certificate, sync)
	}
	discovered := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionDiscovered)
	if discovered.Status != metav1.ConditionFalse || !strings.Contains(discovered.Message, "Ingress "+large.Namespace+"/"+large.Name) {
		t.Errorf("Discovered = %+v", discovered)
	}
}

// If a policy is deleted, only the Secrets stay, and Kubernetes needs a moment for the rest.
// When it is created again, for example because Flux applies it from another place now, the
// listeners still use what it named before. A retained certificate may have been renewed
// after that one.
func TestAPolicyThatIsCreatedAgainNamesTheSameListeners(t *testing.T) {
	t.Parallel()
	for _, deleted := range []string{"nothing yet", "the one in use", "the retained one", "both"} {
		t.Run(deleted, func(t *testing.T) {
			t.Parallel()
			policy, hosts := testPolicy("x.com"), []string{"app.a.x.com", "app.b.x.com"}
			policy.Spec.Grouping = v1alpha1.GroupingPerWildcard
			c := newCluster(t, interceptor.Funcs{}, policy, routes())
			c.route(t, hosts...)
			c.issue(t)
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(policy), policy); err != nil {
				t.Fatal(err)
			}
			policy.Spec.Grouping = v1alpha1.GroupingPerZone
			if err := c.Update(t.Context(), policy); err != nil {
				t.Fatal(err)
			}
			before := c.route(t, hosts...)
			c.issue(t)
			if len(before.Status.RequiredCertificates) != 1 || len(before.Status.RetainedCertificates) != 1 {
				t.Fatalf("status = %+v, want one certificate in use and a retained one", before.Status)
			}
			inUse, retained := before.Status.RequiredCertificates[0].Name, before.Status.RetainedCertificates[0].Name
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: certsNS, Name: retained + "-tls"}}
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(secret), secret); err != nil {
				t.Fatal(err)
			}
			secret.Data[corev1.TLSCertKey] = testutil.NewRootCA(t, "ca").Issue(t, testutil.LeafOptions{
				DNSNames: hosts, KeyType: testutil.ECDSAP256, NotAfter: time.Now().AddDate(0, 0, 200),
			}).CertPEM(t)

			again := testPolicy("x.com")
			again.UID = "another-uid"
			errs := []error{c.Update(t.Context(), secret), c.Delete(t.Context(), policy), c.Create(t.Context(), again)}
			for _, name := range map[string][]string{"the one in use": {inUse}, "the retained one": {retained}, "both": {inUse, retained}}[deleted] {
				meta := metav1.ObjectMeta{Namespace: certsNS, Name: name}
				errs = append(errs, c.Delete(t.Context(), &cmapi.Certificate{ObjectMeta: meta}),
					c.Delete(t.Context(), &v1alpha1.KeyVaultCertificateSync{ObjectMeta: meta}))
			}
			if err := errors.Join(errs...); err != nil {
				t.Fatal(err)
			}
			after := c.route(t, hosts...)
			if got, want := after.Status.ApplicationGateway.Listeners, before.Status.ApplicationGateway.Listeners; !reflect.DeepEqual(got, want) {
				t.Errorf("listeners = %+v, want what they were before, %+v", got, want)
			}
			if certificate, sync := c.exists(t, inUse); !certificate || !sync {
				t.Errorf("nothing renews %s, which the listeners use", inUse)
			}
		})
	}
}

// A listener for *.b.x.com uses the certificate of x.com, because b.x.com was not
// always a zone of its own. That must not end when somebody deletes a part of it.
func TestAKeptNameOutlivesWhatSaysThatItIsThere(t *testing.T) {
	t.Parallel()
	const name = "wildcard-x-com"
	meta := metav1.ObjectMeta{Namespace: certsNS, Name: name}
	for _, deleted := range []client.Object{
		&cmapi.Certificate{ObjectMeta: meta}, &v1alpha1.KeyVaultCertificateSync{ObjectMeta: meta},
	} {
		t.Run(reflect.TypeOf(deleted).Elem().Name(), func(t *testing.T) {
			t.Parallel()
			policy, hosts := testPolicy("x.com"), []string{"app.b.x.com", "www.x.com"}
			c := newCluster(t, interceptor.Funcs{}, policy, routes())
			c.route(t, hosts...)
			c.issue(t)
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(policy), policy); err != nil {
				t.Fatal(err)
			}
			policy.Spec.Zones = []string{"x.com", "b.x.com"}
			if err := errors.Join(c.Update(t.Context(), policy), c.Delete(t.Context(), deleted)); err != nil {
				t.Fatal(err)
			}

			// The first pass creates it again, and the second one finds it without a status.
			for range 2 {
				c.route(t, hosts...)
				if got, want := c.asksFor(t, name), []string{"*.b.x.com", "*.x.com"}; !slices.Equal(got, want) {
					t.Errorf("%s asks for %v, want %v", name, got, want)
				}
			}
		})
	}
}

// At the limit, a certificate that the last pass asked for goes before one that is
// only left over. Its name comes last in the alphabet, which decided before.
func TestWhatIsInUseComesFirstAtTheLimit(t *testing.T) {
	t.Parallel()
	policy := testPolicy("a.com", "b.com")
	policy.Spec.MaxCertificates = 1
	policy.Status.RequiredCertificates = []v1alpha1.PlannedCertificate{{Name: "wildcard-b-com"}}
	c := newCluster(t, interceptor.Funcs{}, slices.Concat(issued("wildcard-a-com", "*.a.com"), issued("wildcard-b-com", "*.b.com"),
		[]client.Object{policy, routes("www.a.com", "www.b.com")})...)

	policy, _, err := c.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	if required := policy.Status.RequiredCertificates; len(required) != 1 || required[0].Name != "wildcard-b-com" {
		t.Errorf("requiredCertificates = %+v, want only wildcard-b-com", required)
	}
}

// A change to a generated resource starts a sync, and a changed Certificate may
// be issued again. So a pass without news writes neither.
func TestASecondPassWritesNothing(t *testing.T) {
	t.Parallel()
	policy := testPolicy("x.com")
	policy.Spec.SyncPolicy = &v1alpha1.SyncPolicySpec{ResyncInterval: "1h", PKCS12Profile: v1alpha1.PKCS12Modern}
	c := newCluster(t, interceptor.Funcs{}, policy, routes("www.x.com"))
	if _, _, err := c.pass(t); err != nil {
		t.Fatal(err)
	}

	// Versions before 0.2.0 wrote the same interval like this.
	key := client.ObjectKey{Namespace: certsNS, Name: "wildcard-x-com"}
	var sync v1alpha1.KeyVaultCertificateSync
	if err := c.Get(t.Context(), key, &sync); err != nil {
		t.Fatal(err)
	}
	sync.Spec.SyncPolicy.ResyncInterval = "1h0m0s"
	if err := c.Update(t.Context(), &sync); err != nil {
		t.Fatal(err)
	}
	version := func(obj client.Object) string {
		if err := c.Get(t.Context(), key, obj); err != nil {
			t.Fatal(err)
		}
		return obj.GetResourceVersion()
	}
	certBefore, syncBefore := version(&cmapi.Certificate{}), version(&v1alpha1.KeyVaultCertificateSync{})

	if _, _, err := c.pass(t); err != nil {
		t.Fatal(err)
	}
	if version(&cmapi.Certificate{}) != certBefore || version(&v1alpha1.KeyVaultCertificateSync{}) != syncBefore {
		t.Error("the second pass wrote a generated resource, want both left alone")
	}
}

// Versions before 0.2.0 set a finalizer. While it is there, a resource cannot be
// deleted without a running operator, and neither can its namespace.
func TestFinalizersOfOlderVersionsAreTakenOff(t *testing.T) {
	t.Parallel()
	const foreign = "example.com/theirs"
	deleted := metav1.NewTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))

	for _, tc := range []struct {
		name       string
		finalizers []string
		deleted    *metav1.Time
		left       []string // nil means that the resource is gone
	}{
		{"in use", []string{v1alpha1.FinalizerName, foreign}, nil, []string{foreign}},
		{"being deleted", []string{v1alpha1.FinalizerName}, &deleted, nil},
		{"being deleted, and somebody else waits", []string{foreign, v1alpha1.FinalizerName}, &deleted, []string{foreign}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := testPolicy("x.com")
			sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: certsNS, Name: "manual"}}
			for _, obj := range []client.Object{policy, sync} {
				obj.SetFinalizers(tc.finalizers)
				obj.SetDeletionTimestamp(tc.deleted)
			}
			c := newCluster(t, interceptor.Funcs{}, policy, sync)
			// The vault name is missing, so the sync ends right after the finalizer.
			syncs := &KeyVaultCertificateSyncReconciler{Client: c.Client, Recorder: c.recorder, Clock: fixedClock{}}
			if _, err := c.policies.Reconcile(t.Context(), requestFor(policy)); err != nil {
				t.Fatal(err)
			}
			if _, err := syncs.Reconcile(t.Context(), requestFor(sync)); err != nil {
				t.Fatal(err)
			}

			for _, obj := range []client.Object{policy, sync} {
				err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), obj)
				if tc.left == nil {
					if !apierrors.IsNotFound(err) {
						t.Errorf("%T: %v with finalizers %v, want it gone", obj, err, obj.GetFinalizers())
					}
					continue
				}
				if err != nil || !slices.Equal(obj.GetFinalizers(), tc.left) {
					t.Errorf("%T: %v, finalizers = %v, want %v", obj, err, obj.GetFinalizers(), tc.left)
				}
			}
			if tc.deleted != nil && len(policy.Status.Conditions)+len(sync.Status.Conditions) != 0 {
				t.Errorf("status = %+v and %+v, want no more work on what is being deleted", policy.Status, sync.Status)
			}
		})
	}
}

// The patch replaces the whole list of finalizers. If somebody adds one in the
// meantime, it has to fail rather than remove that one as well.
func TestDropFinalizerRespectsANewerObject(t *testing.T) {
	t.Parallel()
	policy := testPolicy("x.com")
	policy.Finalizers = []string{v1alpha1.FinalizerName}
	c := newCluster(t, interceptor.Funcs{}, policy)

	var stale, newer v1alpha1.WildcardCertificatePolicy
	for _, obj := range []client.Object{&stale, &newer} {
		if err := c.Get(t.Context(), client.ObjectKey{Name: policyName}, obj); err != nil {
			t.Fatal(err)
		}
	}
	newer.Finalizers = append(newer.Finalizers, "example.com/theirs")
	if err := c.Update(t.Context(), &newer); err != nil {
		t.Fatal(err)
	}
	if err := dropFinalizer(t.Context(), c.Client, &stale); !apierrors.IsConflict(err) {
		t.Errorf("dropFinalizer() = %v, want a conflict", err)
	}
}

func TestAnUnreadableIntervalIsReported(t *testing.T) {
	t.Parallel()
	policy := testPolicy("x.com")
	policy.Spec.SyncPolicy = &v1alpha1.SyncPolicySpec{ResyncInterval: "1d"}
	c := newCluster(t, interceptor.Funcs{}, policy, routes("www.x.com"))

	got, _, err := c.pass(t)
	if err != nil || ready(got).Status != metav1.ConditionTrue {
		t.Fatalf("Ready = %+v, %v; want True, the certificates are fine", ready(got), err)
	}
	const event = `Warning ResyncIntervalIgnored syncPolicy.resyncInterval "1d"`
	if events := c.recorded(); len(events) != 1 || !strings.HasPrefix(events[0], event) {
		t.Errorf("events = %q, want one about the interval", events)
	}

	// The vault name is missing, so the sync itself fails right after.
	sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: "by-hand", Name: "typo"}}
	sync.Spec.SyncPolicy = policy.Spec.SyncPolicy
	c = newCluster(t, interceptor.Funcs{}, sync)
	syncs := &KeyVaultCertificateSyncReconciler{Client: c.Client, Recorder: c.recorder, Clock: fixedClock{}}
	result, err := syncs.Reconcile(t.Context(), requestFor(sync))
	if err != nil || result.RequeueAfter < DefaultResyncInterval || result.RequeueAfter > 2*DefaultResyncInterval {
		t.Errorf("Reconcile() = %+v, %v; want another look in about %s", result, err, DefaultResyncInterval)
	}
	if events := c.recorded(); len(events) != 2 || !strings.HasPrefix(events[0], event) {
		t.Errorf("events = %q, want one about the interval first", events)
	}
}

// The listener names the Key Vault certificate, and only a person changes it.
func TestAMovedCertificateIsAnnounced(t *testing.T) {
	t.Parallel()
	const before, after = "https://v.vault.azure.net/secrets/old", "https://v.vault.azure.net/secrets/new"
	tests := []struct {
		name, status string
		want         int
	}{
		{"first sync", "", 0},
		{"same place", after, 0},
		{"another place", before, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			recorder := events.NewFakeRecorder(10)
			sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: "moved", Name: tc.name}}
			sync.Status.SecretIdentifier = tc.status
			r := &KeyVaultCertificateSyncReconciler{Recorder: recorder, Clock: fixedClock{}}
			r.applyOutcome(sync, app.SyncOutcome{CertificateName: "new", SecretIdentifier: after})

			if len(recorder.Events) != tc.want {
				t.Fatalf("%d events, want %d", len(recorder.Events), tc.want)
			}
			if tc.want == 0 {
				return
			}
			got := <-recorder.Events
			if !strings.HasPrefix(got, "Warning TargetChanged ") || !strings.Contains(got, before) || !strings.Contains(got, after) {
				t.Errorf("event = %q, want TargetChanged with both places", got)
			}
		})
	}
}

// oneBundle is a cluster with one certificate.
type oneBundle struct{ *domain.Bundle }

func (b oneBundle) Load(context.Context, app.SecretRef) (*domain.Bundle, error) { return b.Bundle, nil }

// emptyVault has nothing yet and notes what is imported.
type emptyVault struct{ imported []string }

func (*emptyVault) Snapshot(context.Context, app.VaultRef) (domain.VaultSnapshot, error) {
	return domain.VaultSnapshot{}, nil
}

func (v *emptyVault) Import(_ context.Context, ref app.VaultRef, _ app.ImportRequest) (app.ImportResult, error) {
	v.imported = append(v.imported, ref.CertificateName)
	return app.ImportResult{}, nil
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

// Somebody may change the certificate in Key Vault, and nothing tells the operator.
func TestASyncThatWorkedLooksAgain(t *testing.T) {
	t.Parallel()
	sync := testSync("again")
	sync.Spec.KeyVault.Cloud = string(azure.CloudChina)
	c := newCluster(t, interceptor.Funcs{}, sync)
	r := &KeyVaultCertificateSyncReconciler{
		Client: c.Client, Recorder: c.recorder, Clock: fixedClock{}, Source: oneBundle{bundleFor(t, "a.x.com")}, Vault: &emptyVault{},
	}
	result, err := r.Reconcile(t.Context(), requestFor(sync))
	if err != nil || result.RequeueAfter <= 0 {
		t.Errorf("Reconcile() = %+v, %v; want another look later", result, err)
	}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(sync), sync); err != nil {
		t.Fatal(err)
	}
	if want := "https://my-vault.vault.azure.cn/secrets/again"; sync.Status.SecretIdentifier != want {
		t.Errorf("secretIdentifier = %q, want %q", sync.Status.SecretIdentifier, want)
	}
}

// takenVault has a certificate under every name, and nothing says where it is from.
type takenVault struct{ emptyVault }

func (*takenVault) Snapshot(context.Context, app.VaultRef) (domain.VaultSnapshot, error) {
	return domain.VaultSnapshot{Exists: true, Enabled: true}, nil
}

func TestStrictOwnershipReachesTheSync(t *testing.T) {
	t.Parallel()
	for mode, want := range map[domain.OwnershipMode]int{domain.OwnershipAdoptUntagged: 1, domain.OwnershipStrict: 0} {
		sync := testSync("ownership")
		c, vault := newCluster(t, interceptor.Funcs{}, sync), &takenVault{}
		r := &KeyVaultCertificateSyncReconciler{
			Client: c.Client, Recorder: c.recorder, Clock: fixedClock{}, Source: oneBundle{bundleFor(t, "a.x.com")}, Vault: vault, Ownership: mode,
		}
		if _, err := r.Reconcile(t.Context(), requestFor(sync)); err != nil {
			t.Fatal(err)
		}
		if len(vault.imported) != want {
			t.Errorf("%s: %d imports, want %d", mode, len(vault.imported), want)
		}
	}
}

// Without a certificateName the name comes from the hostnames. The listener does
// not follow, so a new hostname must not change it.
func TestASyncKeepsTheNameItHas(t *testing.T) {
	t.Parallel()
	bundle := bundleFor(t, "a.x.com", "shop.x.com")
	for current, want := range map[string]string{"": "a-x-com", "shop-x-com": "shop-x-com"} {
		sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: "by-hand", Name: "keeps-" + want}}
		sync.Spec.KeyVault.Name, sync.Spec.Source.SecretRef.Name = "my-vault", "any"
		sync.Status.CertificateName = current
		c, vault := newCluster(t, interceptor.Funcs{}, sync), &emptyVault{}
		r := &KeyVaultCertificateSyncReconciler{
			Client: c.Client, Recorder: c.recorder, Clock: fixedClock{}, Source: oneBundle{bundle}, Vault: vault,
		}
		if _, err := r.Reconcile(t.Context(), requestFor(sync)); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(vault.imported, []string{want}) {
			t.Errorf("with %q in status: imported as %q, want %q", current, vault.imported, want)
		}
	}
}

func requestFor(obj client.Object) ctrl.Request {
	return ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
}
