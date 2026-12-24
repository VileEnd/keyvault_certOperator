package hack_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

const chart = "../charts/keyvault-certoperator"

// Turns on everything that has to do with the metrics.
var monitoring = []string{
	"metrics.enabled=true", "metrics.service.create=true",
	"metrics.serviceMonitor.enabled=true", "metrics.prometheusRule.enabled=true",
}

// withEachHelm runs a test with both versions of Helm that the chart works with.
// "make helm-lint" installs them and says where they are.
func withEachHelm(t *testing.T, test func(t *testing.T, helm string)) {
	t.Helper()
	for _, name := range []string{"HELM", "HELM3"} {
		t.Run(name, func(t *testing.T) {
			helm := os.Getenv(name)
			if helm == "" {
				t.Skip("this needs Helm, run it with: make helm-lint")
			}
			t.Parallel()
			test(t, helm)
		})
	}
}

// render returns what Helm makes of a chart with these settings.
func render(t *testing.T, helm, chart string, settings ...string) string {
	t.Helper()
	args := []string{"template", "ci", chart, "--set", "azure.clientId=any"}
	for _, setting := range settings {
		args = append(args, "--set", setting)
	}
	var stderr strings.Builder
	cmd := exec.Command(helm, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template with %q: %v\n%s", settings, err, stderr.String())
	}
	return string(out)
}

// missing returns the lines of one output that another one does not have.
func missing(one, other string) []string {
	have := map[string]int{}
	for line := range strings.Lines(other) {
		have[line]++
	}
	var lines []string
	for line := range strings.Lines(one) {
		if have[line]--; have[line] < 0 && strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	return lines
}

func expectChange(t *testing.T, before, after string, removed, added []string) {
	t.Helper()
	if got := missing(before, after); !slices.Equal(got, removed) {
		t.Errorf("removed %q, want %q", got, removed)
	}
	if got := missing(after, before); !slices.Equal(got, added) {
		t.Errorf("added %q, want %q", got, added)
	}
}

// document holds what the tests look at in a rendered object.
type document struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"metadata"`
	Rules    []rbacv1.PolicyRule `json:"rules"`
	RoleRef  rbacv1.RoleRef      `json:"roleRef"`
	Subjects []rbacv1.Subject    `json:"subjects"`
	Spec     struct {
		Template corev1.PodTemplateSpec `json:"template"`
	} `json:"spec"`
}

func documents(t *testing.T, manifest string) []document {
	t.Helper()
	var docs []document
	for _, text := range regexp.MustCompile(`(?m)^---$`).Split(manifest, -1) {
		var doc document
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("%v in\n%s", err, text)
		}
		if doc.Kind != "" {
			docs = append(docs, doc)
		}
	}
	return docs
}

// Somebody who pins image.tag gets the new chart with the old program, which stops at a
// flag that it does not know. So a new flag comes only with a value that asks for it.
func TestChartDefaults(t *testing.T) {
	want := []string{
		"ServiceAccount ci-keyvault-certoperator",
		"CustomResourceDefinition keyvaultcertificatesyncs.certsync.vileend.io",
		"CustomResourceDefinition wildcardcertificatepolicies.certsync.vileend.io",
		"ClusterRole ci-keyvault-certoperator",
		"ClusterRoleBinding ci-keyvault-certoperator",
		"Role ci-keyvault-certoperator-leader-election",
		"RoleBinding ci-keyvault-certoperator-leader-election",
		"Deployment ci-keyvault-certoperator",
		"--health-probe-bind-address=:8081",
		"--azure-credential=workload-identity",
		"--azure-cloud=AzurePublicCloud",
		"--vault-ownership=adopt-untagged",
		"--leader-elect",
		"--metrics-bind-address=0",
	}

	withEachHelm(t, func(t *testing.T, helm string) {
		var objects, flags []string
		for _, doc := range documents(t, render(t, helm, chart)) {
			objects = append(objects, doc.Kind+" "+doc.Metadata.Name)
			for _, container := range doc.Spec.Template.Spec.Containers {
				flags = append(flags, container.Args...)
			}
		}
		if got := append(objects, flags...); !reflect.DeepEqual(got, want) {
			t.Errorf("the chart renders\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

func TestChartOptions(t *testing.T) {
	tests := []struct {
		name           string
		base, option   []string
		removed, added []string
	}{
		{
			name:   "log level",
			option: []string{"logging.level=debug"},
			added:  []string{"- --zap-log-level=debug"},
		},
		{
			name:    "API group of the ServiceMonitor",
			base:    monitoring,
			option:  []string{"metrics.serviceMonitor.apiVersion=azmonitoring.coreos.com/v1"},
			removed: []string{"apiVersion: monitoring.coreos.com/v1"},
			added:   []string{"apiVersion: azmonitoring.coreos.com/v1"},
		},
		{
			name: "credentials of the ServiceMonitor",
			base: monitoring,
			option: []string{
				"metrics.serviceMonitor.authorization.credentials.name=scraper",
				"metrics.serviceMonitor.authorization.credentials.key=token",
			},
			removed: []string{"bearerTokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token"},
			added:   []string{"authorization:", "credentials:", "key: token", "name: scraper"},
		},
		// Helm removes a value that is set to null. It is the same as turned off.
		{name: "without metrics", option: []string{"metrics=null"}},
		{name: "without metrics.service", base: []string{"metrics.enabled=true"}, option: []string{"metrics.service=null"}},
		{name: "without metrics.serviceMonitor", base: []string{"metrics.enabled=true"}, option: []string{"metrics.serviceMonitor=null"}},
		{name: "without metrics.prometheusRule", base: []string{"metrics.enabled=true"}, option: []string{"metrics.prometheusRule=null"}},
		{name: "without logging", option: []string{"logging=null"}},
	}

	withEachHelm(t, func(t *testing.T, helm string) {
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				before := render(t, helm, chart, tc.base...)
				after := render(t, helm, chart, slices.Concat(tc.base, tc.option)...)
				expectChange(t, before, after, tc.removed, tc.added)
			})
		}
	})
}

// Charts before 0.1.4 needed one of these tags to start at all. Left in place, it must
// not keep the old program running while Helm and Flux report success.
func TestChartIgnoresTheTagsThatOldChartsNeeded(t *testing.T) {
	const ours = "ghcr.io/vileend/keyvault-certoperator"
	withEachHelm(t, func(t *testing.T, helm string) {
		image := func(settings ...string) string {
			t.Helper()
			var images []string
			for _, doc := range documents(t, render(t, helm, chart, settings...)) {
				for _, container := range doc.Spec.Template.Spec.Containers {
					images = append(images, container.Image)
				}
			}
			return strings.Join(images, " ")
		}

		released := image()
		if !regexp.MustCompile(`^` + ours + `:\d+\.\d+\.\d+$`).MatchString(released) {
			t.Fatalf("the chart runs %q, want its own version", released)
		}
		for _, tag := range []string{"v0.1.1", "v0.1.2", "v0.1.3", "latest"} {
			if got := image("image.tag=" + tag); got != released {
				t.Errorf("with image.tag=%s the chart runs %s, want %s", tag, got, released)
			}
			if got, want := image("image.tag="+tag, "image.repository=mirror.example/operator"), "mirror.example/operator:"+tag; got != want {
				t.Errorf("with a copy of the image the chart runs %s, want %s", got, want)
			}
		}
		if got, want := image("image.tag=v0.0.9"), ours+":v0.0.9"; got != want {
			t.Errorf("with another tag the chart runs %s, want %s", got, want)
		}
	})
}

// With "helm upgrade --reuse-values", and with preserveValues in Flux, a value that is
// new in this chart is missing.
func TestChartWithTheValuesOfAnOldRelease(t *testing.T) {
	withEachHelm(t, func(t *testing.T, helm string) {
		old := t.TempDir()
		if err := os.CopyFS(old, os.DirFS(chart)); err != nil {
			t.Fatal(err)
		}
		values, err := os.ReadFile("testdata/values-v0.1.3.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(old, "values.yaml"), values, 0o600); err != nil {
			t.Fatal(err)
		}
		expectChange(t, render(t, helm, chart, monitoring...), render(t, helm, old, monitoring...), nil, nil)
	})
}

// Whoever scrapes the metrics needs this role. The chart does not know who that is, so
// it must not give the role to anybody. And it makes one only on request: the account
// that upgrades the chart may not be allowed to, or somebody made one by that name.
func TestChartRoleForTheMetrics(t *testing.T) {
	const name = "ci-keyvault-certoperator-metrics-reader"
	want := []rbacv1.PolicyRule{{NonResourceURLs: []string{"/metrics"}, Verbs: []string{"get"}}}

	withEachHelm(t, func(t *testing.T, helm string) {
		usual := render(t, helm, chart, monitoring...)
		if strings.Contains(usual, name) {
			t.Errorf("the chart makes the role %s, and nobody asked for it", name)
		}
		for _, question := range []string{"tokenreviews", "subjectaccessreviews"} {
			if !strings.Contains(usual, "- "+question+"\n") {
				t.Errorf("without %s the operator cannot find out who scrapes, and turns everybody away", question)
			}
		}

		var rules []rbacv1.PolicyRule
		for _, doc := range documents(t, render(t, helm, chart, append(monitoring, "metrics.readerRole.create=true")...)) {
			if doc.Kind == "ClusterRole" && doc.Metadata.Name == name {
				rules = doc.Rules
			}
			if doc.RoleRef.Name == name {
				t.Errorf("%s %s binds the role", doc.Kind, doc.Metadata.Name)
			}
		}
		if !reflect.DeepEqual(rules, want) {
			t.Errorf("the role %s has the rules %v, want %v", name, rules, want)
		}
	})
}

// Kubernetes lets nobody grant what they may not do themselves. Somebody may upgrade the
// chart with an account that has just the rights an older chart asked for, so a new right
// needs a value that asks for it.
func TestChartGrantsNothingNew(t *testing.T) {
	content, err := os.ReadFile("testdata/roles-v0.1.3.yaml")
	if err != nil {
		t.Fatal(err)
	}
	old := documents(t, string(content))

	withEachHelm(t, func(t *testing.T, helm string) {
		for _, role := range documents(t, render(t, helm, chart, monitoring...)) {
			for _, rule := range role.Rules {
				for _, verb := range rule.Verbs {
					for _, group := range rule.APIGroups {
						for _, resource := range rule.Resources {
							if !slices.ContainsFunc(old, func(had document) bool {
								return (had.Kind == role.Kind || had.Kind == "ClusterRole") &&
									slices.ContainsFunc(had.Rules, func(rule rbacv1.PolicyRule) bool {
										return slices.Contains(rule.Verbs, verb) &&
											slices.Contains(rule.APIGroups, group) && slices.Contains(rule.Resources, resource)
									})
							}) {
								t.Errorf("%s %s allows to %s %s/%s, and older charts did not", role.Kind, role.Metadata.Name, verb, group, resource)
							}
						}
					}
				}
			}
		}
	})
}

// The operator reads through a cache, which lists and watches, and it writes a status
// with an update. The markers that kubebuilder suggests allow more than that.
func TestRoleAllowsNoUnusedVerbs(t *testing.T) {
	t.Parallel()
	content, err := os.ReadFile("../config/rbac/role.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range documents(t, string(content)) {
		for _, rule := range role.Rules {
			for _, resource := range rule.Resources {
				for _, verb := range rule.Verbs {
					if verb == "get" || verb == "patch" && strings.HasSuffix(resource, "/status") {
						t.Errorf("the role allows to %s %s, and the operator never does", verb, resource)
					}
				}
			}
		}
	}
}

// Somebody may bring a ServiceAccount of their own. Then the operator runs as this one,
// and every right has to go to it.
func TestChartWithAnotherServiceAccount(t *testing.T) {
	want := []string{
		"ClusterRoleBinding /ci-keyvault-certoperator: default/mine",
		"RoleBinding default/ci-keyvault-certoperator-leader-election: default/mine",
		"RoleBinding certs/ci-keyvault-certoperator-secrets: default/mine",
		"Deployment default/ci-keyvault-certoperator: default/mine",
	}
	withEachHelm(t, func(t *testing.T, helm string) {
		var got []string
		for _, doc := range documents(t, render(t, helm, chart,
			"serviceAccount.create=false", "serviceAccount.name=mine", "secretNamespaces={certs}")) {
			about := doc.Kind + " " + doc.Metadata.Namespace + "/" + doc.Metadata.Name + ": "
			for _, subject := range doc.Subjects {
				got = append(got, about+subject.Namespace+"/"+subject.Name)
			}
			if doc.Kind == "Deployment" {
				got = append(got, about+doc.Metadata.Namespace+"/"+doc.Spec.Template.Spec.ServiceAccountName)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("who may do something, and who does it:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

// Told where to look, the operator must not be able to read any other Secret of the
// cluster. Everything else that it may do stays the same.
func TestChartLetsTheOperatorReadSecretsOnlyWhereItIsTold(t *testing.T) {
	withEachHelm(t, func(t *testing.T, helm string) {
		// rights returns who may do what with Secrets, and the other rules for the cluster.
		rights := func(manifest string) (secrets []string, others []rbacv1.PolicyRule) {
			docs := documents(t, manifest)
			for _, binding := range docs {
				for _, role := range docs {
					if role.Kind != binding.RoleRef.Kind || role.Metadata.Name != binding.RoleRef.Name ||
						role.Metadata.Namespace != binding.Metadata.Namespace {
						continue
					}
					for _, rule := range role.Rules {
						if !slices.Contains(rule.Resources, "secrets") {
							if role.Kind == "ClusterRole" {
								others = append(others, rule)
							}
							continue
						}
						where := strconv.Quote(role.Metadata.Namespace)
						if role.Kind == "ClusterRole" {
							where = "every namespace"
						}
						for _, subject := range binding.Subjects {
							secrets = append(secrets, fmt.Sprintf("%s %s/%s: %v %v in %s",
								subject.Kind, subject.Namespace, subject.Name, rule.Verbs, rule.Resources, where))
						}
					}
				}
			}
			return secrets, others
		}

		everywhere := render(t, helm, chart)
		limited := render(t, helm, chart, "secretNamespaces={certs,web,certs}")
		const may = "ServiceAccount default/ci-keyvault-certoperator: [list watch] [secrets] in "
		secrets, others := rights(everywhere)
		if want := []string{may + "every namespace"}; !slices.Equal(secrets, want) {
			t.Errorf("by default: %q, want %q", secrets, want)
		}
		limitedSecrets, limitedOthers := rights(limited)
		if want := []string{may + `"certs"`, may + `"web"`}; !slices.Equal(limitedSecrets, want) {
			t.Errorf("with secretNamespaces: %q, want %q", limitedSecrets, want)
		}
		if len(others) == 0 || !reflect.DeepEqual(others, limitedOthers) {
			t.Errorf("with secretNamespaces, the other rules are\n%v\nwant\n%v", limitedOthers, others)
		}
		// This is how one empties a list on the command line, and Helm makes [""] of it.
		if blank, _ := rights(render(t, helm, chart, "secretNamespaces={}")); !slices.Equal(blank, secrets) {
			t.Errorf("with an empty list: %q, want %q", blank, secrets)
		}
		if flag := "- --secret-namespaces=certs,web,certs"; !slices.Contains(missing(limited, everywhere), flag) {
			t.Errorf("the operator does not get %q", flag)
		}
	})
}

// Helm changes the ClusterRole before it finds out that there is no namespace for one of
// the Roles. The operator that still runs would then see no Secret any more, and would
// not say so.
func TestChartChangesNothingWhileASecretNamespaceIsMissing(t *testing.T) {
	assets, err := testutil.EnvtestAssets()
	if err != nil {
		t.Skipf("this needs an API server, run it with: make helm-lint: %v", err)
	}
	env := &envtest.Environment{BinaryAssetsDirectory: assets}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stopping envtest: %v", err)
		}
	})
	admin, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Nobody finishes the deletion of a namespace here, so this one stays half-way.
	leaving := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "leaving"}}
	if err := errors.Join(admin.Create(t.Context(), leaving), admin.Delete(t.Context(), leaving)); err != nil {
		t.Fatal(err)
	}
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, env.KubeConfig, 0o600); err != nil {
		t.Fatal(err)
	}

	withEachHelm(t, func(t *testing.T, helm string) {
		// Both versions share the cluster, so each one has its own release and namespace.
		release := strings.ToLower(filepath.Base(t.Name()))
		upgrade := func(settings string) (string, error) {
			out, err := exec.CommandContext(t.Context(), helm, "upgrade", "--install", release, chart,
				"--kubeconfig", kubeconfig, "--namespace", release, "--create-namespace",
				"--set", "azure.clientId=any,crds.enabled=false,"+settings).CombinedOutput()
			return string(out), err
		}
		role := func() rbacv1.ClusterRole {
			t.Helper()
			var role rbacv1.ClusterRole
			if err := admin.Get(t.Context(), client.ObjectKey{Name: release + "-keyvault-certoperator"}, &role); err != nil {
				t.Fatal(err)
			}
			return role
		}

		// The namespace of the release is only created after Helm has read the chart.
		if out, err := upgrade("secretNamespaces={" + release + "}"); err != nil {
			t.Fatalf("the first install, with its own namespace: %v\n%s", err, out)
		}
		if out, err := upgrade("secretNamespaces=null"); err != nil {
			t.Fatalf("without a limit: %v\n%s", err, out)
		}
		before := role()
		for _, name := range []string{"missing", "leaving"} {
			if out, err := upgrade("secretNamespaces={kube-system," + name + "}"); err == nil || !strings.Contains(out, fmt.Sprintf("there is no namespace %q", name)) {
				t.Errorf("with the namespace %q: %v, want it to say that there is none\n%s", name, err, out)
			}
		}
		if after := role(); after.ResourceVersion != before.ResourceVersion {
			t.Errorf("the rules are now\n%v\nand were\n%v", after.Rules, before.Rules)
		}
	})
}

// A pod learns its identity when it is created, so another one takes a new pod. A new
// version of the chart is not another identity.
func TestChartReplacesThePodForAnotherIdentity(t *testing.T) {
	withEachHelm(t, func(t *testing.T, helm string) {
		identity := func(chart string, settings ...string) string {
			t.Helper()
			for _, doc := range documents(t, render(t, helm, chart, settings...)) {
				if doc.Kind == "Deployment" {
					return doc.Spec.Template.Annotations["checksum/serviceaccount"]
				}
			}
			t.Fatal("there is no Deployment")
			return ""
		}

		seen := map[string]string{identity(chart): "no other setting"}
		for _, setting := range []string{"azure.clientId=another", "azure.tenantId=another", "serviceAccount.annotations.any=another"} {
			sum := identity(chart, setting)
			if other, ok := seen[sum]; ok || sum == "" {
				t.Errorf("%s gives %q, the same as %s", setting, sum, other)
			}
			seen[sum] = setting
		}
		if sum := identity(chart, "serviceAccount.create=false", "serviceAccount.name=mine"); sum != "" {
			t.Errorf("the pod depends on a ServiceAccount that the chart does not write: %q", sum)
		}

		newer := t.TempDir()
		if err := os.CopyFS(newer, os.DirFS(chart)); err != nil {
			t.Fatal(err)
		}
		about := filepath.Join(newer, "Chart.yaml")
		content, err := os.ReadFile(about)
		if err != nil {
			t.Fatal(err)
		}
		content = regexp.MustCompile(`(?m)^(version|appVersion): .*$`).ReplaceAll(content, []byte("$1: 99.0.0"))
		if err := os.WriteFile(about, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if is, was := identity(newer), identity(chart); is != was {
			t.Errorf("a new version changes %q to %q", was, is)
		}
	})
}

// People paste the commands in an alert into a shell, and every pod that is scraped can
// put any text into a label.
func TestChartAlertsCleanWhatALabelSays(t *testing.T) {
	withEachHelm(t, func(t *testing.T, helm string) {
		used := regexp.MustCompile(`{{[^}]*\$labels\.[^}]*}}`).FindAllString(render(t, helm, chart, monitoring...), -1)
		if len(used) == 0 {
			t.Fatal("no alert uses a label")
		}
		for _, label := range used {
			if !strings.Contains(label, `| reReplaceAll \"^-|[^a-zA-Z0-9._-]\" \"_\" }}`) {
				t.Errorf("an alert shows a label as it is: %s", label)
			}
		}
	})
}
