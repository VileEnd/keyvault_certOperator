package hack_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	_ "github.com/VileEnd/keyvault_certOperator/internal/controller" // it registers the metrics
)

// The other half of this release adds these metrics with these labels. As soon as the
// operator has one, the test below asks to take it off this list.
var announced = map[string][]string{
	"certsync_not_ready_since_timestamp_seconds":           {"kind", "namespace", "name"},
	"certsync_certificate_pending_since_timestamp_seconds": {"policy", "certificate"},
	"certsync_hosts_uncovered":                             {"policy", "reason"},
}

// operatorMetrics returns the metrics that the operator registers, with their labels.
func operatorMetrics() map[string][]string {
	described := make(chan *prometheus.Desc)
	go func() {
		metrics.Registry.(prometheus.Collector).Describe(described)
		close(described)
	}()

	// The library has no other way to read a description than its text.
	text := regexp.MustCompile(`fqName: "(\w+)".*variableLabels: \{(.*)\}\}$`)
	labels := map[string][]string{}
	for desc := range described {
		if part := text.FindStringSubmatch(desc.String()); part != nil {
			labels[part[1]] = strings.Split(part[2], ",")
		}
	}
	return labels
}

// An alert stays silent for good if its metric does not exist or has no such label, and
// nothing says so. The tests of the rules cannot tell: they bring their own series.
func TestAlertsUseMetricsOfTheOperator(t *testing.T) {
	t.Parallel()

	known := operatorMetrics()
	for name, labels := range announced {
		if _, ok := known[name]; ok {
			t.Errorf("the operator has %s, so take it off the list of announced metrics", name)
			continue
		}
		known[name] = labels
	}
	// Prometheus adds these.
	scraped := []string{"namespace", "exported_namespace", "pod", "instance", "job"}

	selector := regexp.MustCompile(`([a-z]+(?:_[a-z]+)+)(?:\{([^}]*)\})?`)
	label := regexp.MustCompile(`(\w+)=`)
	for file, line := range map[string]*regexp.Regexp{
		"../charts/keyvault-certoperator/templates/prometheusrule.yaml": regexp.MustCompile(`(?m)^\s+expr: (.*)$`),
		"../test/alerts/alerts_test.yaml":                               regexp.MustCompile(`(?m)^\s+- series: (.*)$`),
	} {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		lines := line.FindAllStringSubmatch(string(content), -1)
		if len(lines) == 0 {
			t.Errorf("%s has no line that looks like %s", file, line)
		}
		for _, found := range lines {
			for _, part := range selector.FindAllStringSubmatch(found[1], -1) {
				labels, ok := known[part[1]]
				if !ok {
					t.Errorf("%s: the operator has no metric %s", file, part[1])
					continue
				}
				for _, used := range label.FindAllStringSubmatch(part[2], -1) {
					if !slices.Contains(labels, used[1]) && !slices.Contains(scraped, used[1]) {
						t.Errorf("%s: the metric %s has no label %s", file, part[1], used[1])
					}
				}
			}
		}
	}
}
