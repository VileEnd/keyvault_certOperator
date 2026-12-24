package main

import (
	"flag"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/azure"
)

// The Kubernetes client logs what the API server answers, if the level is high enough.
func TestNoLogLevelShowsAPrivateKey(t *testing.T) {
	t.Parallel()
	const key = "cHJpdmF0ZSBrZXk="
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"Secret","apiVersion":"v1","data":{"tls.key":"`+key+`"}}`)
	}))
	defer server.Close()
	client, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}

	for _, level := range []string{"7", "8", "10", "300"} {
		options, err := parseFlags(flag.NewFlagSet("", flag.ContinueOnError), []string{"--zap-log-level=" + level})
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		options.DestWriter = &out
		log := zap.New(zap.UseFlagOptions(options))
		if _, err := client.CoreV1().Secrets("certs").Get(logf.IntoContext(t.Context(), log), "tls", metav1.GetOptions{}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), key) {
			t.Errorf("level %s logs the private key:\n%s", level, &out)
		}
		if !log.V(7).Enabled() {
			t.Errorf("level %s logs less than level 7", level)
		}
	}
}

func TestParseAllowedVaultsResolvesAgainstTheOperatorsCloud(t *testing.T) {
	t.Parallel()
	// A bare name in --allowed-vaults has to resolve to the same URL the
	// controllers derive for a resource naming that vault. Resolving it against
	// a hardcoded public cloud produced an entry nothing could ever match, and
	// ErrVaultNotAllowed is deliberately not retryable -- so on a sovereign
	// cloud every certificate failed permanently.
	tests := []struct {
		name  string
		cloud azure.Cloud
		want  string
	}{
		{name: "public", cloud: azure.CloudPublic, want: "https://kvname.vault.azure.net"},
		{name: "government", cloud: azure.CloudUSGovernment, want: "https://kvname.vault.usgovcloudapi.net"},
		{name: "china", cloud: azure.CloudChina, want: "https://kvname.vault.azure.cn"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			allowed, err := parseAllowedVaults("kvname", tc.cloud)
			if err != nil {
				t.Fatalf("parseAllowedVaults: %v", err)
			}
			if !allowed.Permits(tc.want) {
				t.Errorf("allowlist %s does not permit %q", allowed, tc.want)
			}
			// And it must still be an allowlist, not a pass-through.
			if allowed.Permits("https://other.vault.azure.net") {
				t.Errorf("allowlist %s permits a vault it never named", allowed)
			}
		})
	}
}

func TestParseAllowedVaultsRejectsWhatIsNotAVault(t *testing.T) {
	t.Parallel()
	for _, entry := range []string{"https://attacker.example.com", "no", "bad--name"} {
		if _, err := parseAllowedVaults(entry, azure.CloudPublic); err == nil {
			t.Errorf("parseAllowedVaults(%q) succeeded; want an error at startup", entry)
		}
	}
}

// An entry that no vault can match has to stay. Without it the list could be
// empty, and an empty list allows every vault.
func TestParseAllowedVaultsKeepsAnEntryThatMatchesNothing(t *testing.T) {
	t.Parallel()
	allowed, err := parseAllowedVaults("https://my-vault.westeurope.vault.azure.net", azure.CloudPublic)
	if err != nil {
		t.Fatalf("parseAllowedVaults: %v", err)
	}
	if !allowed.Enforced() || allowed.Permits("https://my-vault.vault.azure.net") {
		t.Errorf("allowlist [%s] does not bound anything", allowed)
	}
}

func TestParseAllowedVaultsEmptyMeansUnrestricted(t *testing.T) {
	t.Parallel()
	allowed, err := parseAllowedVaults("  ,  ", azure.CloudPublic)
	if err != nil {
		t.Fatalf("parseAllowedVaults: %v", err)
	}
	if allowed.Enforced() {
		t.Errorf("allowlist %s is enforced; blank entries must not bound anything", allowed)
	}
}

// switchableMapper serves no kind until it is told to, the way the API server
// does before and after a CRD is installed. The stock mapper is not safe to
// change while it is being read, which the race detector rightly objects to.
type switchableMapper struct {
	meta.RESTMapper
	served atomic.Bool
}

func (m *switchableMapper) RESTMapping(gk schema.GroupKind, _ ...string) (*meta.RESTMapping, error) {
	if !m.served.Load() {
		return nil, &meta.NoKindMatchError{GroupKind: gk}
	}
	return &meta.RESTMapping{}, nil
}

func TestCRDWatcherRestartsOnceTheKindIsServed(t *testing.T) {
	t.Parallel()
	// Gateway API installed after the operator started is otherwise invisible
	// until someone restarts the pod by hand.
	gk := schema.GroupKind{Group: "gateway.networking.k8s.io", Kind: "Gateway"}
	mapper := &switchableMapper{}
	restarted := make(chan struct{})

	watcher := &crdWatcher{
		mapper:   mapper,
		kinds:    []schema.GroupKind{gk},
		version:  "v1",
		interval: 10 * time.Millisecond,
		restart:  func() { close(restarted) },
	}
	go func() { _ = watcher.Start(t.Context()) }()

	select {
	case <-restarted:
		t.Fatal("restarted while the kind was still absent")
	case <-time.After(50 * time.Millisecond):
	}

	mapper.served.Store(true)

	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("did not restart after the kind appeared")
	}
}

// The operator receives nothing from outside these namespaces. Without a list for
// Secrets they follow the one for everything else, which an empty list would undo.
func TestCacheOptionsLimitTheNamespaces(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		watch, secrets  string
		all, forSecrets []string // nil means that nothing is said
	}{
		{},
		{watch: "web, certs", all: []string{"certs", "web"}},
		{secrets: "certs", forSecrets: []string{"certs"}},
		{watch: "web,certs", secrets: "certs", all: []string{"certs", "web"}, forSecrets: []string{"certs"}},
	} {
		got := cacheOptions(options{watchNamespaces: tc.watch, secretNamespaces: tc.secrets})
		if namespaces := slices.Sorted(maps.Keys(got.DefaultNamespaces)); !slices.Equal(namespaces, tc.all) {
			t.Errorf("%+v: the operator sees %q, want %q", tc, namespaces, tc.all)
		}
		for kind, config := range got.ByObject {
			if _, ok := kind.(*corev1.Secret); !ok {
				t.Errorf("%T has options of its own", kind)
			}
			if namespaces := slices.Sorted(maps.Keys(config.Namespaces)); !slices.Equal(namespaces, tc.forSecrets) {
				t.Errorf("%+v: it sees Secrets in %q, want %q", tc, namespaces, tc.forSecrets)
			}
			if tc.forSecrets == nil && config.Namespaces != nil {
				t.Errorf("%+v: an empty list, which means every namespace", tc)
			}
		}
	}
}

// SECURITY.md promises that the operator never asks for the other Secrets.
func TestCacheOptionsAskForManagedSecretsOnly(t *testing.T) {
	t.Parallel()
	for kind, config := range cacheOptions(options{}).ByObject {
		if _, ok := kind.(*corev1.Secret); ok && config.Label != nil && !config.Label.Matches(labels.Set{}) &&
			config.Label.Matches(labels.Set{v1alpha1.LabelManaged: v1alpha1.LabelManagedValue}) {
			return
		}
	}
	t.Error("the operator asks the API server for every Secret in the cluster")
}

func TestMemoryLimit(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	file := func(name, content string) fstest.MapFS { return fstest.MapFS{name: {Data: []byte(content)}} }
	for _, tc := range []struct {
		name string
		fs   fstest.MapFS
		want int64
	}{
		{"cgroup v2", file("memory.max", "268435456\n"), 256 * mib / 10 * 9},
		{"cgroup v1", file("memory/memory.limit_in_bytes", "268435456\n"), 256 * mib / 10 * 9},
		{"no limit in v2", file("memory.max", "max\n"), 0},
		{"no limit in v1", file("memory/memory.limit_in_bytes", "9223372036854771712\n"), 0},
		{"no cgroup", fstest.MapFS{}, 0},
	} {
		if got := memoryLimit(tc.fs); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestMetricsNeedALogin(t *testing.T) {
	t.Parallel()
	if got := managerOptions(options{secureMetrics: true}).Metrics; got.FilterProvider == nil || !got.SecureServing {
		t.Error("anybody who reaches the port can read the metrics")
	}
}

// Before the start nobody has opened a watch, so nothing is known about permissions.
func TestAPodIsNotReadyBeforeItsStart(t *testing.T) {
	t.Parallel()
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(corev1.SchemeGroupVersion.WithKind("Secret"), meta.RESTScopeNamespace)
	c, err := cache.New(&rest.Config{}, cache.Options{Scheme: scheme, Mapper: mapper})
	if err != nil {
		t.Fatal(err)
	}
	if watching(c, []client.Object{&corev1.Secret{}})(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)) == nil {
		t.Error("ready although it has not started yet")
	}
}
