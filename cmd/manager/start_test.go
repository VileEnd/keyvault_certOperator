package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/yaml"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/azure"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

// An upgrade as Kubernetes does it: the old pod leads until a new one is ready.
// A new pod that may not read something it needs must not get that far. One with
// the roles that ship with the operator does, and takes over once the old one
// leaves. So does one that may read Secrets in some namespaces only, if it was told
// to look nowhere else.
func TestANewPodIsReadyOnlyIfItCanDoTheWork(t *testing.T) {
	assets, err := testutil.EnvtestAssets()
	if err != nil {
		t.Skipf("run 'make setup-envtest' to enable this test: %v", err)
	}
	gatewayAPI, err := testutil.ModuleDir("sigs.k8s.io/gateway-api")
	if err != nil {
		t.Fatal(err)
	}
	certManager, err := testutil.ModuleDir("github.com/cert-manager/cert-manager")
	if err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			"../../config/crd/bases",
			filepath.Join(gatewayAPI, "config", "crd", "standard"),
			filepath.Join(certManager, "deploy", "crds", "cert-manager.io_certificates.yaml"),
		},
		ErrorIfCRDPathMissing: true,
		BinaryAssetsDirectory: assets,
	}
	// OpenShift turns this on. A certificate then needs the permission to block the
	// deletion of the policy that owns it.
	env.ControlPlane.GetAPIServer().Configure().Append("enable-admission-plugins", "OwnerReferencesPermissionEnforcement")
	// Also if the start fails, because parts of it are running then.
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stopping envtest: %v", err)
		}
	})
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	create := func(obj client.Object) {
		t.Helper()
		if err := admin.Create(t.Context(), obj); err != nil {
			t.Fatalf("creating %T %s: %v", obj, obj.GetName(), err)
		}
	}

	const namespace = "default"
	var (
		work  rbacv1.ClusterRole
		leads rbacv1.Role
	)
	readManifest(t, "../../config/rbac/role.yaml", &work)
	readManifest(t, "../../config/rbac/leader_election_role.yaml", &leads)
	leads.Namespace = namespace
	create(&leads)

	now := metav1.NowMicro()
	oldPod, lifetime := "the-old-pod", int32(3600)
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: managerOptions(options{}).LeaderElectionID},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity: &oldPod, LeaseDurationSeconds: &lifetime, AcquireTime: &now, RenewTime: &now,
		},
	}
	create(lease)

	secret := func(namespace string, labels map[string]string) *corev1.Secret {
		name := "without-label"
		if len(labels) > 0 {
			name = "with-label"
		}
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels}}
	}
	managed := map[string]string{v1alpha1.LabelManaged: v1alpha1.LabelManagedValue}
	for _, name := range []string{"shop", "blog"} {
		create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})
		create(secret(name, managed))
		create(secret(name, nil))
	}

	t.Setenv("AZURE_CLIENT_ID", "11111111-1111-1111-1111-111111111111")
	t.Setenv("AZURE_TENANT_ID", "22222222-2222-2222-2222-222222222222")
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", "never-read")

	// rules are those of the shipped role for some of its kinds.
	rules := func(which func(kind string) bool) (rules []rbacv1.PolicyRule) {
		for _, rule := range work.Rules {
			rule.Resources = slices.DeleteFunc(slices.Clone(rule.Resources), func(kind string) bool { return !which(kind) })
			if len(rule.Resources) > 0 {
				rules = append(rules, rule)
			}
		}
		return rules
	}
	// newPod starts an operator that has every permission but the one on without. If
	// opts names namespaces for Secrets, it may read them in the first one.
	newPod := func(without string, opts options) pod {
		t.Helper()
		secretNamespaces := splitNamespaces(opts.secretNamespaces)
		user := strings.Join(append([]string{"without", without}, secretNamespaces...), "-")
		subjects := []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}}
		create(&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: user}, Rules: rules(func(kind string) bool { return kind != without }),
		})
		create(&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: user}, Subjects: subjects,
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: user},
		})
		may := func(namespace, role string) {
			create(&rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: user}, Subjects: subjects,
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role},
			})
		}
		may(namespace, leads.Name)
		if len(secretNamespaces) > 0 {
			create(&rbacv1.Role{
				ObjectMeta: metav1.ObjectMeta{Namespace: secretNamespaces[0], Name: user},
				Rules:      rules(func(kind string) bool { return kind == "secrets" }),
			})
			may(secretNamespaces[0], user)
		}
		// Every signed-in user is in this group, a ServiceAccount too.
		identity, err := env.AddUser(envtest.User{Name: user, Groups: []string{"system:authenticated"}}, nil)
		if err != nil {
			t.Fatal(err)
		}

		opts.metricsAddr, opts.probeAddr, opts.leaderElection = "0", freeAddress(t), true
		opts.credentialMode = string(azure.CredentialWorkloadIdentity)
		opts.vaultOwnership = string(domain.OwnershipAdoptUntagged)
		opts.azureCloud, opts.allowedVaults = string(azure.CloudChina), "my-vault"
		managerOpts := managerOptions(opts)
		managerOpts.LeaderElectionNamespace = namespace
		managerOpts.Controller.SkipNameValidation = new(true) // several operators in one process
		mgr, err := newManager(identity.Config(), managerOpts, opts, func() { t.Errorf("%s: wants to restart", user) })
		if err != nil {
			t.Fatalf("%s: putting the operator together: %v", user, err)
		}

		ctx, stop := context.WithCancel(context.Background())
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			if err := mgr.Start(ctx); err != nil {
				t.Errorf("%s: the operator ended with an error: %v", user, err)
			}
		}()
		p := pod{Manager: mgr, address: opts.probeAddr, stop: func() { stop(); <-ended }}
		t.Cleanup(p.stop)
		return p
	}

	// Syncs are not in the list: an index needs them, so without them the start
	// never ends, and such an operator cannot be stopped inside a test.
	incomplete := map[string]pod{}
	for _, kind := range []string{
		"secrets", "wildcardcertificatepolicies", "certificates", "namespaces", "ingresses", "gateways", "httproutes",
	} {
		incomplete[kind] = newPod(kind, options{})
	}
	incomplete["Secrets in every namespace it looks in"] = newPod("secrets", options{secretNamespaces: "shop,blog"})
	limited := newPod("secrets", options{secretNamespaces: "shop"})
	complete := newPod("nothing", options{})
	eventually(t, func() error { return errors.Join(limited.ready(), complete.ready()) })
	// The others get more time than these needed. Each question opens another watch,
	// and the answer takes half a second.
	for range 15 {
		var asked sync.WaitGroup
		for kind, p := range incomplete {
			asked.Go(func() {
				if p.ready() == nil {
					t.Errorf("ready although it may not read %s", kind)
				}
			})
		}
		asked.Wait()
		time.Sleep(200 * time.Millisecond)
	}
	for _, p := range incomplete {
		p.stop()
	}

	// The label selector still applies when there is a list of namespaces.
	cached := limited.GetClient()
	if err := cached.Get(t.Context(), client.ObjectKeyFromObject(secret("shop", managed)), &corev1.Secret{}); err != nil {
		t.Errorf("a Secret for the operator: %v", err)
	}
	if err := cached.Get(t.Context(), client.ObjectKeyFromObject(secret("shop", nil)), &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Errorf("a Secret that is not for the operator: %v, want it not to be received", err)
	}
	limited.stop()

	select {
	case <-complete.Elected():
		t.Fatal("took over while the old pod still led")
	default:
	}
	holder := func() string {
		if err := admin.Get(t.Context(), client.ObjectKeyFromObject(lease), lease); err != nil {
			t.Fatal(err)
		}
		return *lease.Spec.HolderIdentity
	}
	holder()
	lease.Spec.HolderIdentity = new("")
	if err := admin.Update(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	select {
	case <-complete.Elected():
	case <-time.After(30 * time.Second):
		t.Fatal("did not take over after the old pod had left")
	}
	doesItsWork(t, admin, create)
	complete.stop()
	if name := holder(); name != "" {
		t.Errorf("the lease is still held by %q, so the next pod has to wait until it runs out", name)
	}

	// The next one may look into fewer namespaces, and says what is outside of them.
	newPod("another-namespace", options{watchNamespaces: namespace, secretNamespaces: "shop"})
	elsewhere := &v1alpha1.WildcardCertificatePolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "elsewhere"},
		Spec: v1alpha1.WildcardCertificatePolicySpec{
			Zones: []string{"x.com"}, MaxCertificates: 1, CertificateNamespace: "kube-system",
			IssuerRef: v1alpha1.IssuerReference{Name: "any"}, KeyVault: v1alpha1.KeyVaultSpec{Name: "my-vault"},
		},
	}
	create(elsewhere)
	says(t, admin, elsewhere, &elsewhere.Status.Conditions, "--watch-namespaces")
	policy := &v1alpha1.WildcardCertificatePolicy{ObjectMeta: metav1.ObjectMeta{Name: "for-my-vault"}}
	says(t, admin, policy, &policy.Status.Conditions, "--secret-namespaces")
	sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "wildcard-gateway-com"}}
	says(t, admin, sync, &sync.Status.Conditions, "--secret-namespaces")
	// The alert CertSyncOperatorDown looks for this metric with this name.
	eventually(t, func() error {
		families, err := metrics.Registry.Gather()
		if err != nil {
			return err
		}
		for _, family := range families {
			for _, metric := range family.GetMetric() {
				if family.GetName() == "controller_runtime_max_concurrent_reconciles" &&
					metric.GetLabel()[0].GetValue() == "keyvaultcertificatesync" && metric.GetGauge().GetValue() > 0 {
					return nil
				}
			}
		}
		return errors.New("the sync controller does not run under this name")
	})
}

// doesItsWork checks what an operator can do with the roles and the flags it has, and
// that includes changing and deleting what it has made.
func doesItsWork(t *testing.T, admin client.Client, create func(client.Object)) {
	t.Helper()
	const namespace = "default"
	hostname := gatewayv1.Hostname("www.gateway.com")
	create(&gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "web"},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "any", Listeners: []gatewayv1.Listener{
			{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname},
		}},
	})
	create(&gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "web"},
		Spec:       gatewayv1.HTTPRouteSpec{Hostnames: []gatewayv1.Hostname{"www.route.com"}},
	})
	policyFor := func(vault string) *v1alpha1.WildcardCertificatePolicy {
		return &v1alpha1.WildcardCertificatePolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "for-" + vault},
			Spec: v1alpha1.WildcardCertificatePolicySpec{
				Zones: []string{"gateway.com", "route.com"}, MaxCertificates: 5, OrphanPolicy: v1alpha1.OrphanPrune,
				SyncPolicy: &v1alpha1.SyncPolicySpec{ResyncInterval: "1h"},
				IssuerRef:  v1alpha1.IssuerReference{Name: "any"}, CertificateNamespace: namespace, KeyVault: v1alpha1.KeyVaultSpec{Name: vault},
			},
		}
	}
	generated := func(want ...string) {
		t.Helper()
		eventually(t, func() error {
			var certificates cmapi.CertificateList
			var syncs v1alpha1.KeyVaultCertificateSyncList
			if err := errors.Join(admin.List(t.Context(), &certificates), admin.List(t.Context(), &syncs)); err != nil {
				return err
			}
			var got []string
			for _, certificate := range certificates.Items {
				got = append(got, "Certificate "+certificate.Name+" from "+certificate.Spec.IssuerRef.Name)
			}
			for _, sync := range syncs.Items {
				got = append(got, "sync "+sync.Name+" every "+sync.Spec.SyncPolicy.ResyncInterval)
			}
			if !slices.Equal(got, want) {
				return fmt.Errorf("there are %q, want %q", got, want)
			}
			return nil
		})
	}
	policy := policyFor("my-vault")
	create(policy)
	want := []string{
		"Certificate wildcard-gateway-com from any", "Certificate wildcard-route-com from any",
		"sync wildcard-gateway-com every 1h", "sync wildcard-route-com every 1h",
	}
	generated(want...)
	// One that somebody deletes comes back, and not only with the next resync.
	deleted := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "wildcard-route-com"}}
	if err := admin.Delete(t.Context(), deleted); err != nil {
		t.Fatal(err)
	}
	generated(want...)
	eventually(t, func() error {
		if err := admin.Get(t.Context(), client.ObjectKeyFromObject(policy), policy); err != nil {
			return err
		}
		policy.Spec.Zones = []string{"gateway.com"}
		policy.Spec.IssuerRef.Name, policy.Spec.SyncPolicy.ResyncInterval = "another", "2h"
		return admin.Update(t.Context(), policy)
	})
	generated("Certificate wildcard-gateway-com from another", "sync wildcard-gateway-com every 2h")

	// Both controllers know the vaults and the cloud from the flags. In another cloud,
	// my-vault would have an address that is not on the list.
	syncTo := func(name, vault string) *v1alpha1.KeyVaultCertificateSync {
		sync := &v1alpha1.KeyVaultCertificateSync{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
		sync.Spec.Source.SecretRef.Name, sync.Spec.KeyVault.Name = "none", vault
		return sync
	}
	allowed := syncTo("wildcard-gateway-com", "my-vault")
	says(t, admin, allowed, &allowed.Status.Conditions, "SourceNotFound: ")
	elsewhere, forbidden := policyFor("another-vault"), syncTo("elsewhere", "another-vault")
	create(elsewhere)
	create(forbidden)
	says(t, admin, elsewhere, &elsewhere.Status.Conditions, "https://another-vault.vault.azure.cn")
	says(t, admin, forbidden, &forbidden.Status.Conditions, "https://another-vault.vault.azure.cn")
	eventually(t, func() error {
		var events eventsv1.EventList
		if err := admin.List(t.Context(), &events, client.InNamespace(namespace)); err != nil {
			return err
		}
		if !slices.ContainsFunc(events.Items, func(event eventsv1.Event) bool { return event.Regarding.Name == forbidden.Name }) {
			return fmt.Errorf("no event says what is wrong with %s", forbidden.Name)
		}
		return nil
	})
}

// says waits until the Ready condition of a resource has this in its reason or message.
func says(t *testing.T, admin client.Client, obj client.Object, conditions *[]metav1.Condition, want string) {
	t.Helper()
	eventually(t, func() error {
		if err := admin.Get(t.Context(), client.ObjectKeyFromObject(obj), obj); err != nil {
			return err
		}
		ready := meta.FindStatusCondition(*conditions, v1alpha1.ConditionReady)
		if ready == nil || !strings.Contains(ready.Reason+": "+ready.Message, want) {
			return fmt.Errorf("%T %s: Ready = %+v, want %q", obj, obj.GetName(), ready, want)
		}
		return nil
	})
}

// pod is an operator that runs inside this test.
type pod struct {
	ctrl.Manager
	address string
	stop    func()
}

// ready asks the way the kubelet does.
func (p pod) ready() error {
	response, err := http.Get("http://" + p.address + "/readyz")
	if err != nil {
		return err
	}
	if err := response.Body.Close(); err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: %s", response.Status)
	}
	return nil
}

// readManifest reads the first object of a file.
func readManifest(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.UnmarshalStrict(raw, into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func eventually(t *testing.T, check func() error) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}
