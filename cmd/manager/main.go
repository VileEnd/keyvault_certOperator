// Command manager runs the keyvault-cert-operator control loops.
//
// This file is the composition root: it is the only place that knows about the
// domain, the use cases, the adapters and Kubernetes all at once. Everything it
// wires together depends inwards only.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/controller"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/azure"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
)

var (
	scheme = runtime.NewScheme()
	setup  = ctrl.Log.WithName("setup")
)

func init() {
	utilRuntimeMust(clientgoscheme.AddToScheme(scheme))
	utilRuntimeMust(v1alpha1.AddToScheme(scheme))
	utilRuntimeMust(cmapi.AddToScheme(scheme))
	utilRuntimeMust(gatewayv1.Install(scheme))
}

type options struct {
	metricsAddr      string
	probeAddr        string
	secureMetrics    bool
	enableHTTP2      bool
	leaderElection   bool
	watchNamespaces  string
	secretNamespaces string
	credentialMode   string
	allowedVaults    string
	vaultOwnership   string
	azureCloud       string
}

func main() {
	if err := run(); err != nil {
		setup.Error(err, "the operator exited with an error")
		os.Exit(1)
	}
}

func run() error {
	var opts options
	flag.StringVar(&opts.metricsAddr, "metrics-bind-address", "0",
		"Address the metrics endpoint binds to. \"0\" disables it.")
	flag.StringVar(&opts.probeAddr, "health-probe-bind-address", ":8081",
		"Address the health probe endpoint binds to.")
	flag.BoolVar(&opts.secureMetrics, "metrics-secure", true,
		"Serve metrics over HTTPS with authentication and authorization.")
	flag.BoolVar(&opts.enableHTTP2, "enable-http2", false,
		"Enable HTTP/2 on the metrics and webhook servers. Off by default to avoid the "+
			"HTTP/2 rapid-reset denial-of-service vectors.")
	flag.BoolVar(&opts.leaderElection, "leader-elect", false,
		"Enable leader election, so only one replica reconciles at a time.")
	flag.StringVar(&opts.watchNamespaces, "watch-namespaces", "",
		"Comma-separated namespaces to restrict the cache to. Empty means all namespaces.")
	flag.StringVar(&opts.secretNamespaces, "secret-namespaces", "",
		"Comma-separated namespaces to read Secrets in. The operator then needs the right to read them "+
			"only there. Empty means every namespace it watches.")
	flag.StringVar(&opts.allowedVaults, "allowed-vaults", "",
		"Comma-separated Key Vault names or base URLs this operator may write to. "+
			"Empty permits any vault the identity has rights on. Set this to the same "+
			"vault the identity was granted, so a resource naming another vault fails "+
			"fast as a configuration error instead of backing off against a 403.")
	flag.StringVar(&opts.vaultOwnership, "vault-ownership", string(domain.OwnershipAdoptUntagged),
		"Which existing Key Vault certificates a sync may import over. adopt-untagged (default) "+
			"refuses one this operator synced from a different Secret but takes over one it never "+
			"touched; strict also refuses those; off checks nothing.")
	flag.StringVar(&opts.azureCloud, "azure-cloud", string(azure.CloudPublic),
		"The Azure cloud this operator's identity lives in: "+strings.Join(azure.KnownClouds(), ", ")+". "+
			"It resolves every bare Key Vault name -- in --allowed-vaults and in any resource that "+
			"does not name a cloud of its own -- so a sovereign-cloud deployment sets it once here "+
			"rather than on every resource.")
	flag.StringVar(&opts.credentialMode, "azure-credential", string(azure.CredentialWorkloadIdentity),
		"How to authenticate to Azure: workload-identity (default) or default (local development only).")

	logOptions, err := parseFlags(flag.CommandLine, os.Args[1:])
	if err != nil {
		return err
	}
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(logOptions)))
	if limit := memoryLimit(os.DirFS("/sys/fs/cgroup")); limit > 0 && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(limit)
	}
	ctx, stop := context.WithCancel(ctrl.SetupSignalHandler())
	defer stop()

	mgr, err := newManager(ctrl.GetConfigOrDie(), managerOptions(opts), opts, stop)
	if err != nil {
		return err
	}
	setup.Info("starting manager")
	if err := mgr.Start(ctx); err != nil {
		return fmt.Errorf("running the manager: %w", err)
	}
	return nil
}

// parseFlags reads the command line and returns the options for the logger.
//
// It lowers --zap-log-level to 7. From 8 on, the Kubernetes client logs what the API
// server answers, and for a Secret that is the private key.
func parseFlags(flags *flag.FlagSet, args []string) (*zap.Options, error) {
	var options zap.Options
	options.BindFlags(flags)
	if err := flags.Parse(args); err != nil {
		return nil, err
	}
	level := flags.Lookup("zap-log-level").Value
	if number, err := strconv.Atoi(level.String()); err == nil && number > 7 {
		_ = level.Set("7")
	}
	return &options, nil
}

// memoryLimit returns 90% of what the container may use, or 0 if it has no limit. Close to that,
// Go clears up more often. Without it, Go lets garbage grow to the size of what is in use, and
// the kernel stops the operator although half of the memory is free.
func memoryLimit(cgroup fs.FS) int64 {
	for _, file := range []string{"memory.max", "memory/memory.limit_in_bytes"} { // version 2 and 1
		content, err := fs.ReadFile(cgroup, file)
		if err != nil {
			continue
		}
		// Without a limit, version 2 says "max" and version 1 a number that no machine has.
		if limit, err := strconv.ParseInt(strings.TrimSpace(string(content)), 10, 64); err == nil && limit < 1<<50 {
			return limit / 10 * 9
		}
	}
	return 0
}

// newManager puts the operator together. restart ends the process, which the
// Deployment then starts again.
func newManager(cfg *rest.Config, managerOpts ctrl.Options, opts options, restart func()) (ctrl.Manager, error) {
	cfg = rest.CopyConfig(cfg)
	cfg.Wrap(kube.LimitPages)
	mgr, err := ctrl.NewManager(cfg, managerOpts)
	if err != nil {
		return nil, fmt.Errorf("creating the manager: %w", err)
	}

	cloud, err := azure.ParseCloud(opts.azureCloud)
	if err != nil {
		return nil, fmt.Errorf("parsing --azure-cloud: %w", err)
	}

	credential, err := azure.NewCredential(azure.CredentialMode(opts.credentialMode))
	if err != nil {
		return nil, err
	}
	vault := azure.NewRepository(azure.NewClientFactory(credential, nil))
	clock := app.RealClock{}

	allowedVaults, err := parseAllowedVaults(opts.allowedVaults, cloud)
	if err != nil {
		return nil, fmt.Errorf("parsing --allowed-vaults: %w", err)
	}
	if allowedVaults.Enforced() {
		setup.Info("Key Vault writes are restricted", "allowedVaults", allowedVaults.String())
	} else {
		setup.Info("no --allowed-vaults set; any vault the identity has rights on may be written to")
	}

	ownership, err := domain.ParseOwnershipMode(opts.vaultOwnership)
	if err != nil {
		return nil, fmt.Errorf("parsing --vault-ownership: %w", err)
	}

	if err := (&controller.KeyVaultCertificateSyncReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: mgr.GetEventRecorder("keyvaultcertificatesync"),
		Source:   kube.NewSecretSource(mgr.GetClient()),
		Vault:    vault,
		Clock:    clock,

		Cloud:            cloud,
		AllowedVaults:    allowedVaults,
		Ownership:        ownership,
		SecretNamespaces: splitNamespaces(opts.secretNamespaces),
	}).SetupWithManager(mgr); err != nil {
		return nil, fmt.Errorf("setting up the certificate sync controller: %w", err)
	}

	// The watches on Gateway API have to be decided here, before the manager
	// starts: controller-runtime cannot open an informer for a type the API server
	// does not serve. cert-manager, by contrast, is probed on every reconcile.
	//
	// The two kinds are probed separately. They are normally installed together,
	// but the listener hostnames are the only source that sees a route which
	// inherits its hostname instead of stating one, so losing them silently would
	// be the difference between discovering a wildcard and discovering nothing.
	watches := []client.Object{&networkingv1.Ingress{}}
	var missing []schema.GroupKind
	discover := func(kind string, obj client.Object) (bool, error) {
		gk := schema.GroupKind{Group: gatewayv1.GroupName, Kind: kind}
		served, err := kube.Served(mgr.GetRESTMapper(), gk, gatewayv1.GroupVersion.Version)
		switch {
		case err != nil:
			return false, err
		case served:
			watches = append(watches, obj)
		default:
			missing = append(missing, gk)
		}
		return served, nil
	}
	httpRoutes, err := discover("HTTPRoute", &gatewayv1.HTTPRoute{})
	if err != nil {
		return nil, err
	}
	gateways, err := discover("Gateway", &gatewayv1.Gateway{})
	if err != nil {
		return nil, err
	}
	switch {
	case httpRoutes && gateways:
		setup.Info("Gateway API detected; discovering Gateway listener and HTTPRoute hostnames")
	case httpRoutes || gateways:
		setup.Info("Gateway API only partially present; discovery may be incomplete",
			"httpRoutes", httpRoutes, "gateways", gateways)
	default:
		setup.Info("Gateway API not detected; discovering hostnames from Ingress only. " +
			"The operator restarts itself once Gateway API is installed.")
	}

	// A watch can only be opened at startup, so a kind that was missing then
	// stays unwatched for the life of the process. Rather than leave that to
	// someone remembering to restart the pod, the operator notices the kind
	// being served and exits; the Deployment brings it back with the watch.
	if len(missing) > 0 {
		if err := mgr.Add(&crdWatcher{
			mapper:   mgr.GetRESTMapper(),
			kinds:    missing,
			version:  gatewayv1.GroupVersion.Version,
			interval: crdPollInterval,
			restart:  restart,
		}); err != nil {
			return nil, fmt.Errorf("adding the Gateway API watcher: %w", err)
		}
	}

	certificates := kube.NewCertificateWriter(mgr.GetClient(), mgr.GetRESTMapper())
	if err := (&controller.WildcardCertificatePolicyReconciler{
		Client:              mgr.GetClient(),
		Scheme:              mgr.GetScheme(),
		Recorder:            mgr.GetEventRecorder("wildcardcertificatepolicy"),
		Certificates:        certificates,
		Clock:               clock,
		HTTPRoutesAvailable: httpRoutes,
		GatewaysAvailable:   gateways,
		Cloud:               cloud,
		AllowedVaults:       allowedVaults,
		WatchNamespaces:     splitNamespaces(opts.watchNamespaces),
		SecretNamespaces:    splitNamespaces(opts.secretNamespaces),
	}).SetupWithManager(mgr, watches); err != nil {
		return nil, fmt.Errorf("setting up the wildcard policy controller: %w", err)
	}

	// Neither probe reaches out to Azure. Making liveness depend on Key Vault
	// would turn an Azure outage into a CrashLoopBackOff, losing leader election
	// for a dependency the operator cannot influence.
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return nil, fmt.Errorf("adding the health check: %w", err)
	}
	watched := append(slices.Clone(watches), &corev1.Namespace{},
		&corev1.Secret{}, &v1alpha1.KeyVaultCertificateSync{}, &v1alpha1.WildcardCertificatePolicy{})
	// Without cert-manager the operator works as well, and there is nothing to watch.
	certManager, err := certificates.Available(context.Background())
	if err != nil {
		return nil, err
	}
	if certManager {
		watched = append(watched, &cmapi.Certificate{})
	}
	if err := mgr.AddReadyzCheck("readyz", watching(mgr.GetCache(), watched)); err != nil {
		return nil, fmt.Errorf("adding the readiness check: %w", err)
	}
	return mgr, nil
}

// watching is ready once the operator sees every kind it works on. Kubernetes
// keeps the old pod until then, so a pod that lacks a permission does not replace
// one that works.
//
// It opens the watches itself, because the controllers do so only on the leader,
// and that is the old pod. It waits for the start first: the manager waits without
// a limit for every watch it knows by then, while a controller gives up after two
// minutes and ends the process.
func watching(c cache.Cache, kinds []client.Object) healthz.Checker {
	return func(req *http.Request) error {
		// Kubernetes gives a probe one second.
		ctx, cancel := context.WithTimeout(req.Context(), 500*time.Millisecond)
		defer cancel()

		if !c.WaitForCacheSync(ctx) {
			return errors.New("the caches are not filled yet")
		}
		for _, kind := range kinds {
			if _, err := c.GetInformer(ctx, kind); err != nil {
				return fmt.Errorf("watching %T: %w", kind, err)
			}
		}
		return nil
	}
}

func managerOptions(opts options) ctrl.Options {
	var tlsOpts []func(*tls.Config)
	if !opts.enableHTTP2 {
		tlsOpts = append(tlsOpts, func(c *tls.Config) { c.NextProtos = []string{"http/1.1"} })
	}

	metricsOptions := metricsserver.Options{
		BindAddress:   opts.metricsAddr,
		SecureServing: opts.secureMetrics,
		TLSOpts:       tlsOpts,
	}
	if opts.secureMetrics {
		metricsOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	return ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsOptions,
		HealthProbeBindAddress: opts.probeAddr,
		LeaderElection:         opts.leaderElection,
		LeaderElectionID:       "keyvault-certoperator.certsync.vileend.io",
		// The process ends when the manager does, so the lease can be handed over at
		// once instead of running out.
		LeaderElectionReleaseOnCancel: true,
		Cache:                         cacheOptions(opts),
	}
}

// cacheOptions restricts what the operator ever holds in memory.
//
// The Secret cache is limited to objects carrying the managed label. This is the
// single most valuable control here: it is what the API server is asked to
// watch, not a filter applied afterwards, so the operator never receives -- let
// alone caches -- the private keys of Secrets that are none of its business. The
// same selector is mirrored in the controller's watch predicate.
//
// Of the other kinds it keeps only what it reads, see [kube.Trim].
func cacheOptions(opts options) cache.Options {
	return cache.Options{
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}: {
				Label:      controller.ManagedSecretSelector(),
				Transform:  kube.Trim,
				Namespaces: onlyIn(splitNamespaces(opts.secretNamespaces)),
			},
		},
		DefaultTransform:  kube.Trim,
		NewInformer:       kube.NewInformer,
		DefaultNamespaces: onlyIn(splitNamespaces(opts.watchNamespaces)),
	}
}

// onlyIn limits a cache to these namespaces. If there are none it returns nil and
// not an empty map, which would let Secrets ignore the default for everything else.
func onlyIn(namespaces []string) map[string]cache.Config {
	if len(namespaces) == 0 {
		return nil
	}
	configs := make(map[string]cache.Config, len(namespaces))
	for _, namespace := range namespaces {
		configs[namespace] = cache.Config{}
	}
	return configs
}

// parseAllowedVaults resolves each entry through the same resolver the
// controllers use, so a bare name and its URL compare equal and an entry that
// is not a vault at all is rejected at startup rather than silently never
// matching anything.
//
// The cloud is the operator's own, not a hardcoded public one. Resolving a bare
// name against the wrong cloud yields an allowlist entry that no resource can
// ever match, so on a sovereign cloud every certificate would fail as
// ErrVaultNotAllowed -- terminally, since that error is deliberately not
// retryable.
func parseAllowedVaults(value string, cloud azure.Cloud) (domain.VaultAllowlist, error) {
	var allowed domain.VaultAllowlist
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		url, err := azure.VaultURL(entry, cloud)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", entry, err)
		}
		allowed = append(allowed, url)
	}
	return allowed, nil
}

// crdPollInterval is how often the operator looks for kinds that were not
// served when it started.
const crdPollInterval = time.Minute

// crdWatcher restarts the operator when a kind it could not watch at startup
// starts being served.
type crdWatcher struct {
	mapper   meta.RESTMapper
	kinds    []schema.GroupKind
	version  string
	interval time.Duration
	restart  func()
}

var (
	_ manager.Runnable               = (*crdWatcher)(nil)
	_ manager.LeaderElectionRunnable = (*crdWatcher)(nil)
)

// NeedLeaderElection is false so that standby replicas restart too. Otherwise
// one of them would later take over the lease still lacking the watch.
func (w *crdWatcher) NeedLeaderElection() bool { return false }

// Start polls until one of the kinds appears, then asks for a restart.
func (w *crdWatcher) Start(ctx context.Context) error {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			for _, kind := range w.kinds {
				// An API server that does not answer says nothing about the kind.
				if served, err := kube.Served(w.mapper, kind, w.version); err == nil && served {
					setup.Info("a kind that was absent at startup is now served; restarting to watch it",
						"kind", kind.String())
					w.restart()
					return nil
				}
			}
		}
	}
}

func splitNamespaces(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func utilRuntimeMust(err error) {
	if err != nil {
		panic(err)
	}
}
