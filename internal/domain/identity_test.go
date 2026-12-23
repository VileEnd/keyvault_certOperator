package domain_test

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// covering says what an existing certificate is for.
func covering(covers string, cert domain.ExistingCertificate) domain.ExistingCertificate {
	cert.Covers = covers
	return cert
}

// A listener finds its certificate by name, and only a person can change the
// listener. So whatever appears in the cluster, a certificate keeps its name, and
// its name never goes to another one.
func TestBuildPlanKeepsTheNameOfACertificate(t *testing.T) {
	t.Parallel()
	const collision = "wildcard-foo-example-com"
	tests := []struct {
		name     string
		existing []domain.ExistingCertificate
		in       domain.PlanInput
		want     map[string]string // what it covers: its name
		orphans  []string
	}{
		{
			name:     "a hostname that sorts first",
			existing: []domain.ExistingCertificate{covering("zone:x.com", served("wildcard-b-x-com", "*.b.x.com"))},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			name:     "the wildcard of the zone",
			existing: []domain.ExistingCertificate{covering("zone:x.com", served("wildcard-b-x-com", "*.b.x.com"))},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.b.x.com"}, IssueZoneWildcards: true},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			name:     "none of the old hostnames",
			existing: []domain.ExistingCertificate{covering("zone:x.com", served("wildcard-b-x-com", "*.b.x.com"))},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			name: "a zone that leads to the same name and sorts first",
			existing: []domain.ExistingCertificate{
				covering("zone:foo.example.com", served(collision, "*.foo.example.com")),
			},
			in: domain.PlanInput{
				Zones: []string{"foo-example.com", "foo.example.com"},
				Hosts: []string{"app.foo-example.com", "app.foo.example.com"},
			},
			want: map[string]string{
				"zone:foo.example.com": collision,
				"zone:foo-example.com": domain.DisambiguateVaultName(collision, "zone:foo-example.com"),
			},
		},
		{
			name: "the name belongs to one that is not planned now",
			existing: []domain.ExistingCertificate{
				covering("zone:foo.example.com", served(collision, "*.foo.example.com")),
			},
			in: domain.PlanInput{
				Zones: []string{"foo-example.com", "foo.example.com"}, Hosts: []string{"app.foo-example.com"},
			},
			want: map[string]string{
				"zone:foo-example.com": domain.DisambiguateVaultName(collision, "zone:foo-example.com"),
			},
			orphans: []string{collision},
		},
		{
			name: "a wildcard after the bare domain",
			existing: []domain.ExistingCertificate{
				covering("name:x.com", served("x-com", "x.com")),
			},
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"x.com", "app.x.com"}, Grouping: domain.GroupingPerWildcard,
			},
			want: map[string]string{"name:*.x.com": "x-com"},
		},
		{
			name: "one certificate per wildcard instead of per zone",
			existing: []domain.ExistingCertificate{
				covering("zone:x.com", served("wildcard-x-com", "*.b.x.com", "*.x.com")),
			},
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}, Grouping: domain.GroupingPerWildcard,
			},
			want: map[string]string{"name:*.x.com": "wildcard-x-com", "name:*.b.x.com": "wildcard-b-x-com"},
		},
		{
			name: "and back",
			existing: []domain.ExistingCertificate{
				covering("name:*.x.com", served("wildcard-x-com", "*.x.com")),
				covering("name:*.b.x.com", served("wildcard-b-x-com", "*.b.x.com")),
			},
			in:      domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:    map[string]string{"zone:x.com": "wildcard-x-com"},
			orphans: []string{"wildcard-b-x-com"},
		},
		{
			name:     "a wider zone",
			existing: []domain.ExistingCertificate{covering("zone:b.x.com", served("wildcard-b-x-com", "*.b.x.com"))},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			// Its certificate has names that are not allowed any more. Taking it over
			// would take them off at once, and a listener may still use them.
			name:     "a narrower zone",
			existing: []domain.ExistingCertificate{covering("zone:x.com", served("wildcard-x-com", "*.b.x.com", "*.x.com"))},
			in:       domain.PlanInput{Zones: []string{"b.x.com"}, Hosts: []string{"app.b.x.com"}},
			want:     map[string]string{"zone:b.x.com": "wildcard-b-x-com"},
			orphans:  []string{"wildcard-x-com"},
		},
		{
			name:     "a narrower zone that leads to the same name",
			existing: []domain.ExistingCertificate{covering("zone:x.com", served("wildcard-b-x-com", "*.b.x.com", "*.c.x.com"))},
			in:       domain.PlanInput{Zones: []string{"b.x.com"}, Hosts: []string{"app.b.x.com"}},
			want:     map[string]string{"zone:b.x.com": domain.DisambiguateVaultName("wildcard-b-x-com", "zone:b.x.com")},
			orphans:  []string{"wildcard-b-x-com"},
		},
		{
			name: "back after it was not needed for a while",
			existing: []domain.ExistingCertificate{
				covering("zone:x.com", served("wildcard-z-x-com", "*.z.x.com")),
				covering("zone:y.com", served("wildcard-y-com", "*.y.com")),
			},
			in:   domain.PlanInput{Zones: []string{"x.com", "y.com"}, Hosts: []string{"app.x.com", "app.y.com"}},
			want: map[string]string{"zone:x.com": "wildcard-z-x-com", "zone:y.com": "wildcard-y-com"},
		},

		// Versions before 0.4.0 did not write down what a certificate is for.
		{
			name:     "from an older version, with a hostname that sorts first",
			existing: []domain.ExistingCertificate{served("wildcard-b-x-com", "*.b.x.com")},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			name: "from an older version that has renamed it",
			existing: []domain.ExistingCertificate{
				served("wildcard-b-x-com", "*.b.x.com"), served("wildcard-x-com", "*.b.x.com", "*.x.com"),
			},
			in:      domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:    map[string]string{"zone:x.com": "wildcard-x-com"},
			orphans: []string{"wildcard-b-x-com"},
		},
		{
			name: "from an older version that gave it a digest",
			existing: []domain.ExistingCertificate{
				served(collision, "*.foo-example.com"),
				// What it was called when it had one hostname more.
				served(collision+"-00000000", "*.b.foo.example.com", "*.foo.example.com"),
				served(collision+"-11111111", "*.foo.example.com"),
			},
			in: domain.PlanInput{
				Zones: []string{"foo-example.com", "foo.example.com"},
				Hosts: []string{"app.foo-example.com", "app.foo.example.com"},
			},
			want:    map[string]string{"zone:foo-example.com": collision, "zone:foo.example.com": collision + "-11111111"},
			orphans: []string{collision + "-00000000"},
		},
		{
			name:     "from an older version, not in Key Vault yet, and its Certificate deleted",
			existing: []domain.ExistingCertificate{{Name: "wildcard-x-com"}},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.in.Existing, tc.in.DiscoveryComplete = tc.existing, true
			got := plan(t, tc.in)

			names := map[string]string{}
			for _, cert := range got.Certificates {
				names[cert.Covers] = cert.Name
			}
			if !slices.IsSortedFunc(got.Certificates, func(a, b domain.CertificateRequest) int { return strings.Compare(a.Name, b.Name) }) {
				t.Errorf("certificates = %+v, want them sorted by name", got.Certificates)
			}
			if !maps.Equal(names, tc.want) {
				t.Errorf("names = %v, want %v", names, tc.want)
			}
			var orphans []string
			for _, orphan := range got.Orphans {
				orphans = append(orphans, orphan.Name)
			}
			if !slices.Equal(orphans, tc.orphans) {
				t.Errorf("orphans = %v, want %v", orphans, tc.orphans)
			}
		})
	}
}

// Of several certificates that could be meant, the closest one is taken, and then
// the oldest, because a listener is most likely to use that one.
func TestBuildPlanContinuesTheClosestCertificate(t *testing.T) {
	t.Parallel()
	older := func(cert domain.ExistingCertificate) domain.ExistingCertificate {
		cert.Created = now.AddDate(-1, 0, 0)
		return cert
	}
	required := func(cert domain.ExistingCertificate) domain.ExistingCertificate {
		cert.Required = true
		return cert
	}
	tests := []struct {
		name     string
		existing []domain.ExistingCertificate
		want     string
	}{
		{"planned last time", []domain.ExistingCertificate{
			older(served("wildcard-one", "*.a.x.com", "*.b.x.com")), required(served("wildcard-two", "*.b.x.com", "*.c.x.com")),
		}, "wildcard-two"},
		{"more names in common", []domain.ExistingCertificate{
			older(served("wildcard-one", "*.a.x.com")), served("wildcard-two", "*.a.x.com", "*.b.x.com", "*.c.x.com"),
		}, "wildcard-two"},
		{"fewer other names", []domain.ExistingCertificate{
			older(served("wildcard-one", "*.a.x.com", "*.b.x.com", "*.c.x.com")), served("wildcard-two", "*.a.x.com", "*.b.x.com"),
		}, "wildcard-two"},
		{"older", []domain.ExistingCertificate{
			served("wildcard-one", "*.a.x.com"), older(served("wildcard-two", "*.a.x.com")),
		}, "wildcard-two"},
		{"first in order", []domain.ExistingCertificate{
			served("wildcard-two", "*.a.x.com"), served("wildcard-one", "*.a.x.com"),
		}, "wildcard-one"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for i := range tc.existing {
				tc.existing[i].Name += "-x-com"
				if tc.existing[i].Created.IsZero() {
					tc.existing[i].Created = now
				}
			}
			got := plan(t, domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com", "app.b.x.com"}, Existing: tc.existing,
			})
			if len(got.Certificates) != 1 || got.Certificates[0].Name != tc.want+"-x-com" {
				t.Errorf("certificates = %+v, want only %s-x-com", got.Certificates, tc.want)
			}
		})
	}
}

// A digest is short, so another name can already have it.
func TestBuildPlanFindsAFreeName(t *testing.T) {
	t.Parallel()
	const name, covers = "wildcard-foo-example-com", "zone:foo-example.com"
	taken := []domain.ExistingCertificate{
		covering("zone:foo.example.com", served(name, "*.foo.example.com")),
		covering("zone:other.com", served(domain.DisambiguateVaultName(name, covers), "*.other.com")),
	}
	got := plan(t, domain.PlanInput{Zones: []string{"foo-example.com"}, IssueZoneWildcards: true, Existing: taken})
	if len(got.Certificates) != 1 {
		t.Fatalf("certificates = %+v, want one", got.Certificates)
	}
	if free := got.Certificates[0].Name; free == taken[0].Name || free == taken[1].Name || !strings.HasPrefix(free, name+"-") {
		t.Errorf("name = %q, want one that starts with %q and is not taken", free, name)
	}
}

// Whatever happens to hostnames, zones, limits and grouping: a listener that was
// set up from the policy's list goes on getting a certificate for its hostname, and
// two passes never disagree.
func TestAListenerNeverLosesItsCertificate(t *testing.T) {
	t.Parallel()
	type listener struct{ certificate, dnsName string }
	for seed := range uint64(3000) {
		cluster := newRandomCluster(seed)
		// It starts as an older version left it.
		cluster.change()
		cluster.runV013(t)
		cluster.change()
		listeners := map[listener]bool{}
		for _, cert := range cluster.runV013(t).Certificates {
			for _, dnsName := range cert.DNSNames {
				listeners[listener{cert.Name, dnsName}] = true
			}
		}

		for pass := range 8 {
			cluster.change()
			before := maps.Clone(cluster.covers)
			got := plan(t, cluster.input())
			cluster.apply(got)
			names := map[string]bool{}
			for _, cert := range got.Certificates {
				if names[cert.Name] {
					t.Fatalf("seed %d, pass %d: two certificates are called %s", seed, pass, cert.Name)
				}
				names[cert.Name] = true
				for name, covers := range before {
					if covers == cert.Covers && name != cert.Name {
						t.Fatalf("seed %d, pass %d: %s was called %s, now %s", seed, pass, covers, name, cert.Name)
					}
				}
				for _, dnsName := range cert.DNSNames {
					listeners[listener{cert.Name, dnsName}] = true
				}
			}
			for l := range listeners {
				if slices.Contains(cluster.certificates[l.certificate], l.dnsName) {
					continue
				}
				if cluster.allows(l.dnsName) {
					t.Fatalf("seed %d, pass %d: %s has lost %s\nhosts: %v\nzones: %v",
						seed, pass, l.certificate, l.dnsName, cluster.hosts, cluster.zones)
				}
				delete(listeners, l)
			}

			// The same again, from what is there now and in another order.
			in := cluster.input()
			cluster.Shuffle(len(in.Existing), func(i, j int) { in.Existing[i], in.Existing[j] = in.Existing[j], in.Existing[i] })
			cluster.Shuffle(len(in.Hosts), func(i, j int) { in.Hosts[i], in.Hosts[j] = in.Hosts[j], in.Hosts[i] })
			if again := plan(t, in); !reflect.DeepEqual(again.Certificates, got.Certificates) {
				t.Fatalf("seed %d, pass %d: planned %+v, and then %+v", seed, pass, got.Certificates, again.Certificates)
			}
		}
	}
}
