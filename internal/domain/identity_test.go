package domain_test

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// covering says what an existing certificate is for.
func covering(covers string, cert domain.ExistingCertificate) domain.ExistingCertificate {
	cert.Covers = covers
	return cert
}

// required says that the last pass planned an existing certificate.
func required(cert domain.ExistingCertificate) domain.ExistingCertificate {
	cert.Required = true
	return cert
}

// left is what there still is of a certificate after it was pruned.
func left(name string, dnsNames ...string) domain.ExistingCertificate {
	return domain.ExistingCertificate{Name: name, InSecret: dnsNames, Gone: true, NotAfter: now.AddDate(0, 1, 0)}
}

// A listener finds its certificate by name, and only a person can change the
// listener. So whatever appears in the cluster, a certificate keeps its name, and
// its name never goes to another one.
func TestBuildPlanKeepsTheNameOfACertificate(t *testing.T) {
	t.Parallel()
	const collision = "wildcard-foo-example-com"
	refused := covering("zone:x.com", served("b-x-com", "b.x.com"))
	refused.DNSNames = []string{"*.x.com"}
	refusedToo := covering("zone:x.com", served("wildcard-b-x-com", "*.a.b.x.com", "*.b.x.com"))
	refusedToo.DNSNames = []string{"*.a.b.x.com", "*.b.x.com", "*.x.com"}
	refusedAfterRename := required(served(collision, "*.foo.example.com"))
	refusedAfterRename.DNSNames = []string{"*.foo-example.com", "*.foo.example.com"}
	refusedInOneZone := served("wildcard-one-x-com", "*.a.x.com")
	refusedInOneZone.DNSNames = []string{"*.a.x.com", "*.new.b.x.com"}
	widened := covering("zone:x.com", required(served("wildcard-b-x-com", "*.b.x.com")))
	widened.DNSNames = []string{"*.b.x.com", "*.x.com"}
	neverIssued := covering("zone:x.com", domain.ExistingCertificate{Name: "wildcard-x-com", DNSNames: []string{"*.x.com"}})
	implied := covering("zone:b.x.com", served("wildcard-b-x-com", "*.x.com"))
	implying := covering("zone:x.com", served("wildcard-x-com", "*.x.com"))
	replaced := covering("zone:x.com", left("wildcard-one-x-com", "*.x.com"))
	replaced.NotAfter = now.AddDate(0, 0, 10)
	expired := left("wildcard-b-x-com-1", "*.b.x.com")
	expired.NotAfter = now.AddDate(0, 0, -1)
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
			want: map[string]string{"name:x.com": "x-com"},
		},
		{
			// The certificate was for both until nothing routed the wildcard any more.
			name: "a wildcard that comes back after the bare domain",
			existing: []domain.ExistingCertificate{
				covering("name:x.com", served("wildcard-x-com", "x.com")),
			},
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"app.x.com"}, Grouping: domain.GroupingPerWildcard,
			},
			want: map[string]string{"name:x.com": "wildcard-x-com"},
		},
		{
			name: "one certificate per wildcard instead of per zone",
			existing: []domain.ExistingCertificate{
				covering("zone:x.com", served("wildcard-x-com", "*.b.x.com", "*.x.com")),
			},
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}, Grouping: domain.GroupingPerWildcard,
			},
			want: map[string]string{"name:x.com": "wildcard-x-com", "name:b.x.com": "wildcard-b-x-com"},
		},
		{
			name: "and back",
			existing: []domain.ExistingCertificate{
				covering("name:x.com", served("wildcard-x-com", "*.x.com")),
				covering("name:b.x.com", served("wildcard-b-x-com", "*.b.x.com")),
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
			name:     "a wider zone that is taken back, because the CA refused its name",
			existing: []domain.ExistingCertificate{refused},
			in:       domain.PlanInput{Zones: []string{"b.x.com"}, Hosts: []string{"b.x.com"}},
			want:     map[string]string{"zone:b.x.com": "b-x-com"},
		},
		{
			// The certificate of the zone inside is the only one of the two that a listener can use.
			name:     "one zone instead of two, while the CA refuses the certificate of the wider one",
			existing: []domain.ExistingCertificate{covering("zone:b.x.com", required(served("wildcard-b-x-com", "*.b.x.com"))), required(neverIssued)},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
			orphans:  []string{"wildcard-x-com"},
		},
		{
			// A listener can use it only for the zone inside, and no other certificate is for that.
			name:     "and the two zones again",
			existing: []domain.ExistingCertificate{widened, neverIssued},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			// Here another one is for the zone inside. It is not on the last list, because the route
			// was gone for a moment. The names have to stay.
			name:     "two zones, after the only route of the inner one was gone for a moment",
			existing: []domain.ExistingCertificate{widened, covering("zone:b.x.com", served("wildcard-b-x-com-1", "*.b.x.com"))},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com", "zone:b.x.com": "wildcard-b-x-com-1"},
		},
		{
			// 0.5.0 did not write on the Secret what it is for.
			name:     "the same, after an older version has pruned the one for the zone inside",
			existing: []domain.ExistingCertificate{widened, left("wildcard-b-x-com-1", "*.b.x.com")},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com", "zone:b.x.com": "wildcard-b-x-com-1"},
		},
		{
			// No listener can use that one any more, but the first one is in use.
			name:     "the same after that one has expired",
			existing: []domain.ExistingCertificate{widened, expired},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			name:     "the same, but the pruned one is not good for the hostname of the zone inside",
			existing: []domain.ExistingCertificate{widened, left("wildcard-c-b-x-com", "*.c.b.x.com")},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			// It renews in any case. The first one would not, after "x.com" is taken away again.
			name:     "the same, but a version before 0.4.0 made that one, and it is still there",
			existing: []domain.ExistingCertificate{widened, served("wildcard-b-x-com-1", "*.b.x.com")},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
			orphans:  []string{"wildcard-b-x-com-1"},
		},
		{
			// The CA refuses the names of both zones. "*.x.com" waits now, so the first one has only the name of the
			// other zone. Nobody has changed anything, so the names have to stay.
			name: "a zone inside of another one, while the CA refuses the certificates of both",
			existing: []domain.ExistingCertificate{
				covering("zone:x.com", required(served("wildcard-b-x-com", "*.b.x.com"))),
				covering("zone:b.x.com", required(domain.ExistingCertificate{Name: "b-x-com", DNSNames: []string{"*.b.x.com", "b.x.com"}})),
			},
			in:   domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com", "b.x.com"}},
			want: map[string]string{"zone:x.com": "wildcard-b-x-com", "zone:b.x.com": "b-x-com"},
		},
		{
			// The first one is good for both hostnames of the zone, whatever it was for. A new one for
			// the wider zone can wait for the CA without harm. The last one is from long ago.
			name: "a zone between two others",
			existing: []domain.ExistingCertificate{
				covering("zone:x.com", required(served("wildcard-b-x-com", "*.b.x.com"))),
				covering("zone:a.b.x.com", required(served("a-b-x-com", "a.b.x.com"))),
				covering("zone:b.x.com", served("b-x-com", "b.x.com")),
			},
			in:      domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com", "a.b.x.com"}},
			want:    map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
			orphans: []string{"a-b-x-com", "b-x-com"},
		},
		{
			// The first one only asks for what it has, so it renews in any case. The second one also
			// asks for the refused name. It would expire if nothing went on with it.
			name:     "a wider zone that is taken back, with the certificate of another zone inside of it",
			existing: []domain.ExistingCertificate{covering("zone:a.b.x.com", required(served("a-b-x-com", "a.b.x.com"))), widened},
			in:       domain.PlanInput{Zones: []string{"b.x.com"}, Hosts: []string{"app.b.x.com", "a.b.x.com"}},
			want:     map[string]string{"zone:b.x.com": "wildcard-b-x-com"},
			orphans:  []string{"a-b-x-com"},
		},
		{
			name:     "a zone that comes back, because the CA refused the name of the other one",
			existing: []domain.ExistingCertificate{refused},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"b.x.com"}},
			want:     map[string]string{"zone:b.x.com": "b-x-com"},
		},
		{
			name:     "two zones instead of a wider one, because the CA refused its name",
			existing: []domain.ExistingCertificate{refusedToo},
			in:       domain.PlanInput{Zones: []string{"b.x.com", "a.b.x.com"}, Hosts: []string{"app.a.b.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:a.b.x.com": "wildcard-a-b-x-com", "zone:b.x.com": "wildcard-b-x-com"},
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
		{
			// The hostname belongs into the new zone now, and may come back there.
			name:     "a new zone for a hostname that is gone",
			existing: []domain.ExistingCertificate{covering("zone:x.com", served("wildcard-b-x-com", "*.b.x.com"))},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com"},
			orphans:  []string{"wildcard-b-x-com"},
		},
		{
			name: "a new zone, while the old one has two",
			existing: []domain.ExistingCertificate{
				covering("zone:x.com", required(served("wildcard-x-com", "*.x.com"))),
				covering("zone:x.com", served("wildcard-a-x-com", "*.x.com")),
			},
			in:      domain.PlanInput{Zones: []string{"x.com", "y.com"}, Hosts: []string{"app.x.com", "app.y.com"}},
			want:    map[string]string{"zone:x.com": "wildcard-x-com", "zone:y.com": "wildcard-y-com"},
			orphans: []string{"wildcard-a-x-com"},
		},
		{
			name:     "a new zone for the only hostname",
			existing: []domain.ExistingCertificate{covering("zone:x.com", required(served("wildcard-b-x-com", "*.b.x.com")))},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			// Its own name is the one that has to wait, see renewable.
			name: "only a name of the other zone is on it",
			existing: []domain.ExistingCertificate{
				covering("zone:x.com", required(served("wildcard-b-x-com", "*.b.x.com"))),
				covering("zone:b.x.com", required(served("wildcard-b-x-com-1", "*.b.x.com"))),
			},
			in:   domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want: map[string]string{"zone:x.com": "wildcard-b-x-com", "zone:b.x.com": "wildcard-b-x-com-1"},
		},
		{
			name: "each of the two has only a name of the other zone",
			existing: []domain.ExistingCertificate{
				covering("zone:x.com", required(served("wildcard-b-x-com", "*.b.x.com"))),
				covering("zone:b.x.com", required(served("wildcard-a-x-com", "*.a.x.com"))),
			},
			in:   domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want: map[string]string{"zone:x.com": "wildcard-b-x-com", "zone:b.x.com": "wildcard-a-x-com"},
		},
		{
			name:     "only the wildcard of the other zone is on it, which is good for its own name",
			existing: []domain.ExistingCertificate{required(implied), required(implying)},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			name:     "the same, after its route was gone for a moment",
			existing: []domain.ExistingCertificate{implied, required(implying)},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			name:     "the same, after the route of the other zone was gone for a moment",
			existing: []domain.ExistingCertificate{required(implied), implying},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			// cert-manager can be told to delete the Secret with the Certificate. The new one has the
			// name of the old one, so the listener goes on.
			name:     "the same, after the other one was pruned and left no Secret",
			existing: []domain.ExistingCertificate{required(implied)},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			// Its zone is still there, and so may its other hostname be tomorrow.
			name:     "a new zone while the rest of the old one is gone",
			existing: []domain.ExistingCertificate{covering("zone:x.com", served("wildcard-x-com", "*.b.x.com", "*.x.com"))},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.b.x.com"}},
			want:     map[string]string{"zone:b.x.com": "wildcard-b-x-com"},
			orphans:  []string{"wildcard-x-com"},
		},

		// A pruned certificate is still in Key Vault, and a listener may still use it.
		{
			name:     "back after it was pruned, with a hostname that sorts first",
			existing: []domain.ExistingCertificate{left("wildcard-b-x-com", "*.b.x.com")},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			name:     "back after it was pruned, with none of the old hostnames",
			existing: []domain.ExistingCertificate{left("wildcard-b-x-com", "*.b.x.com")},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			name:     "only the bare domain is back after it was pruned",
			existing: []domain.ExistingCertificate{left("wildcard-x-com", "*.x.com")},
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"x.com"}, Grouping: domain.GroupingPerWildcard,
			},
			want: map[string]string{"name:x.com": "wildcard-x-com"},
		},
		{
			name:     "the name belongs to one that was pruned",
			existing: []domain.ExistingCertificate{left(collision, "*.foo.example.com")},
			in: domain.PlanInput{
				Zones: []string{"foo-example.com", "foo.example.com"}, Hosts: []string{"app.foo-example.com"},
			},
			want: map[string]string{
				"zone:foo-example.com": domain.DisambiguateVaultName(collision, "zone:foo-example.com"),
			},
		},
		{
			// The second one was renewed last. It has a name of the other zone on it, because a
			// listener used that when the zone was new.
			name: "back after the policy was deleted, with a name that moved to another certificate",
			existing: []domain.ExistingCertificate{
				replaced, covering("zone:x.com", left("wildcard-two-x-com", "*.b.x.com", "*.x.com")),
				covering("zone:b.x.com", left("wildcard-b-x-com", "*.b.x.com")),
			},
			in:   domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.x.com", "app.b.x.com"}},
			want: map[string]string{"zone:x.com": "wildcard-two-x-com", "zone:b.x.com": "wildcard-b-x-com"},
		},
		{
			name:     "the Secret that is left cannot be read",
			existing: []domain.ExistingCertificate{left("wildcard-x-com"), left("wildcard-y-com")},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com"},
		},
		{
			name:     "a Secret that cannot be read, of another certificate",
			existing: []domain.ExistingCertificate{left("wildcard-y-com")},
			in:       domain.PlanInput{Zones: []string{"x.com", "y.com"}, Hosts: []string{"app.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-x-com"},
		},
		{
			name: "another policy has the name for other hostnames",
			in: domain.PlanInput{
				Zones: []string{"foo-example.com"}, Hosts: []string{"app.foo-example.com"},
				Others: []domain.ExistingCertificate{left(collision, "*.foo.example.com")},
			},
			want: map[string]string{
				"zone:foo-example.com": domain.DisambiguateVaultName(collision, "zone:foo-example.com"),
			},
		},
		{
			name: "another policy has the name for a wider zone",
			in: domain.PlanInput{
				Zones: []string{"b.x.com"}, Hosts: []string{"app.b.x.com"},
				Others: []domain.ExistingCertificate{left("wildcard-b-x-com", "*.b.x.com", "*.x.com")},
			},
			want: map[string]string{
				"zone:b.x.com": domain.DisambiguateVaultName("wildcard-b-x-com", "zone:b.x.com"),
			},
		},
		{
			name: "another policy has the name for another hostname in the zone",
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"app.a-b.x.com"},
				Others: []domain.ExistingCertificate{left("wildcard-a-b-x-com", "*.a.b.x.com")},
			},
			want: map[string]string{
				"zone:x.com": domain.DisambiguateVaultName("wildcard-a-b-x-com", "zone:x.com"),
			},
		},
		{
			// As if the policy had been deleted and created again under another name.
			name: "another policy has the name for the same zone",
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"app.b.x.com"},
				Others: []domain.ExistingCertificate{left("wildcard-b-x-com", "*.x.com")},
			},
			want: map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			// The same, while nothing routes one of the two hostnames that lead to the name.
			name: "another policy has the name for this hostname and another one",
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"app.a-b.x.com"},
				Others: []domain.ExistingCertificate{left("wildcard-a-b-x-com", "*.a-b.x.com", "*.a.b.x.com")},
			},
			want: map[string]string{"zone:x.com": "wildcard-a-b-x-com"},
		},
		{
			name: "another policy's Secret cannot be read",
			in: domain.PlanInput{
				Zones: []string{"x.com"}, Hosts: []string{"app.x.com"},
				Others: []domain.ExistingCertificate{left("wildcard-x-com")},
			},
			want: map[string]string{"zone:x.com": "wildcard-x-com"},
		},
		{
			name:     "another policy had the name before",
			existing: []domain.ExistingCertificate{covering("zone:foo-example.com", served(collision, "*.foo-example.com"))},
			in: domain.PlanInput{
				Zones: []string{"foo-example.com"}, Hosts: []string{"app.foo-example.com"},
				Others: []domain.ExistingCertificate{left(collision, "*.foo.example.com")},
			},
			want: map[string]string{"zone:foo-example.com": collision},
		},

		// Versions before 0.4.0 did not write down what a certificate is for.
		{
			// Each hostname has had a certificate named after it.
			name: "from an older version, while a hostname is gone",
			existing: []domain.ExistingCertificate{
				served("wildcard-a-x-com", "*.a.x.com"), required(served("wildcard-x-com", "*.a.x.com", "*.x.com")),
			},
			in:      domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com"}},
			want:    map[string]string{"zone:x.com": "wildcard-x-com"},
			orphans: []string{"wildcard-a-x-com"},
		},
		{
			name: "from an older version, while all of its hostnames are gone",
			existing: []domain.ExistingCertificate{
				served("wildcard-a-x-com", "*.a.x.com"), required(served("wildcard-x-com", "*.x.com")),
			},
			in:      domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com"}},
			want:    map[string]string{"zone:x.com": "wildcard-x-com"},
			orphans: []string{"wildcard-a-x-com"},
		},
		{
			name:     "from an older version, with a hostname that sorts first",
			existing: []domain.ExistingCertificate{served("wildcard-b-x-com", "*.b.x.com")},
			in:       domain.PlanInput{Zones: []string{"x.com"}, Hosts: []string{"app.a.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-b-x-com"},
		},
		{
			// One of the zones is newer than the certificate, so it could be for either.
			name:     "from an older version, for two zones, and none of its hostnames is there",
			existing: []domain.ExistingCertificate{served("wildcard-x-com", "*.a.b.x.com", "*.x.com")},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.b.x.com"}},
			want:     map[string]string{"zone:b.x.com": "wildcard-b-x-com"},
			orphans:  []string{"wildcard-x-com"},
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
			// The first one has names of both zones, so it could be for either.
			name: "from an older version that gave it a digest, after the other one took in its names",
			existing: []domain.ExistingCertificate{
				required(served(collision, "*.foo-example.com", "*.foo.example.com", "foo.example.com")),
				required(served(collision+"-11111111", "*.foo.example.com", "foo.example.com")),
			},
			in: domain.PlanInput{
				Zones: []string{"foo-example.com", "foo.example.com"},
				Hosts: []string{"app.foo-example.com", "app.foo.example.com", "foo.example.com"},
			},
			want: map[string]string{"zone:foo-example.com": collision, "zone:foo.example.com": collision + "-11111111"},
		},
		{
			// The same, but the CA refuses the first one its own name. So only that of the other
			// zone is in use, and a listener may be on the second one already.
			name:     "from an older version that gave it a digest, while the CA refuses the other one",
			existing: []domain.ExistingCertificate{refusedAfterRename, required(served(collision+"-11111111", "*.foo.example.com"))},
			in: domain.PlanInput{
				Zones: []string{"foo-example.com", "foo.example.com"},
				Hosts: []string{"app.foo-example.com", "app.foo.example.com"},
			},
			want: map[string]string{"zone:foo-example.com": collision, "zone:foo.example.com": collision + "-11111111"},
		},
		{
			// Either of them asks for names of both zones, but one is only in use for the first zone.
			name:     "from an older version, both for two zones, and the CA refuses one of them a name",
			existing: []domain.ExistingCertificate{served("wildcard-both-x-com", "*.a.x.com", "*.b.x.com"), refusedInOneZone},
			in:       domain.PlanInput{Zones: []string{"x.com", "b.x.com"}, Hosts: []string{"app.a.x.com", "app.b.x.com"}},
			want:     map[string]string{"zone:x.com": "wildcard-one-x-com", "zone:b.x.com": "wildcard-both-x-com"},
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
	until := func(days int, cert domain.ExistingCertificate) domain.ExistingCertificate {
		cert.NotAfter = now.AddDate(0, 0, days)
		return cert
	}
	tests := []struct {
		name     string
		existing []domain.ExistingCertificate
		want     string
	}{
		{"not only a Secret", []domain.ExistingCertificate{
			older(left("wildcard-one", "*.a.x.com", "*.b.x.com")), served("wildcard-two", "*.c.x.com"),
		}, "wildcard-two"},
		// Only one that is in use gets renewed.
		{"pruned last", []domain.ExistingCertificate{
			older(until(-1, left("wildcard-one", "*.a.x.com", "*.b.x.com"))), left("wildcard-two", "*.b.x.com"),
		}, "wildcard-two"},
		// If the policy was deleted, a retained one can be the last that was renewed. Only the
		// other one says what it was for.
		{"deleted with the policy", []domain.ExistingCertificate{
			covering("zone:x.com", until(10, left("wildcard-one", "*.a.x.com"))), until(60, left("wildcard-two", "*.a.x.com")),
		}, "wildcard-one"},
		// The zone was gone until now. Its listener still has the name of the first one.
		{"pruned, and expired since then", []domain.ExistingCertificate{
			covering("zone:x.com", until(-1, left("wildcard-one", "*.a.x.com", "*.b.x.com"))), served("wildcard-two", "*.b.x.com"),
		}, "wildcard-one"},
		// The first one had a name of another certificate on it, so it may have been that one.
		{"pruned, and certain", []domain.ExistingCertificate{
			left("wildcard-one", "*.a.x.com", "*.b.x.com", "*.a.y.com"), until(-1, left("wildcard-two", "*.b.x.com")),
		}, "wildcard-two"},
		{"planned last time", []domain.ExistingCertificate{
			older(served("wildcard-one", "*.a.x.com", "*.b.x.com")), required(served("wildcard-two", "*.b.x.com", "*.c.x.com")),
		}, "wildcard-two"},
		// An older version renamed it, after this one had written down what the first is for.
		{"planned last time, by an older version", []domain.ExistingCertificate{
			covering("zone:x.com", older(served("wildcard-one", "*.a.x.com", "*.b.x.com"))), required(served("wildcard-two", "*.b.x.com")),
		}, "wildcard-two"},
		// If the status is lost, the name an older version would give now is the best guess.
		{"with the name that a new one would get", []domain.ExistingCertificate{
			older(served("wildcard-one", "*.a.x.com", "*.b.x.com")), served("wildcard-a", "*.a.x.com"),
		}, "wildcard-a"},
		{"more names in common", []domain.ExistingCertificate{
			older(served("wildcard-one", "*.a.x.com")), served("wildcard-two", "*.a.x.com", "*.b.x.com", "*.c.x.com"),
		}, "wildcard-two"},
		{"fewer other names", []domain.ExistingCertificate{
			older(served("wildcard-one", "*.a.x.com", "*.b.x.com", "*.c.x.com")), served("wildcard-two", "*.a.x.com", "*.b.x.com"),
		}, "wildcard-two"},
		{"older", []domain.ExistingCertificate{
			served("wildcard-one", "*.a.x.com"), older(served("wildcard-two", "*.a.x.com")),
		}, "wildcard-two"},
		// Both are still renewed, one after the other. That must not change the answer.
		{"older, whichever was renewed last", []domain.ExistingCertificate{
			until(80, served("wildcard-one", "*.a.x.com")), older(until(20, served("wildcard-two", "*.a.x.com"))),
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
				Zones: []string{"x.com", "y.com"}, Hosts: []string{"app.a.x.com", "app.b.x.com"}, Existing: tc.existing,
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
	for _, in := range []domain.PlanInput{{Existing: taken}, {Others: taken}} {
		in.Zones, in.IssueZoneWildcards = []string{"foo-example.com"}, true
		got := plan(t, in)
		if len(got.Certificates) != 1 {
			t.Fatalf("certificates = %+v, want one", got.Certificates)
		}
		if free := got.Certificates[0].Name; free == taken[0].Name || free == taken[1].Name || !strings.HasPrefix(free, name+"-") {
			t.Errorf("name = %q, want one that starts with %q and is not taken", free, name)
		}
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
			got := plan(t, cluster.input())
			cluster.apply(got)
			names := map[string]bool{}
			for _, cert := range got.Certificates {
				if names[cert.Name] {
					t.Fatalf("seed %d, pass %d: two certificates are called %s", seed, pass, cert.Name)
				}
				names[cert.Name] = true
				for _, dnsName := range cert.DNSNames {
					listeners[listener{cert.Name, dnsName}] = true
				}
			}
			for l := range listeners {
				if serves(cluster.certificates[l.certificate], l.dnsName) {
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

// What a certificate is for decides its name for good, and the name never goes to
// another one. Hostnames may come and go in any order, and in between the certificate
// may be renewed or pruned, or somebody deletes a part of it.
func TestWhatACertificateIsForDecidesItsName(t *testing.T) {
	t.Parallel()
	for seed := range uint64(4000) {
		cluster := newRandomCluster(seed)
		prunes, samePolicy := cluster.IntN(2) == 0, cluster.IntN(2) == 0
		cluster.change()
		// It starts as an older version left it.
		for range 3 {
			cluster.hosts = cluster.pick(cluster.possibleHosts, cluster.IntN(12))
			cluster.runV013(t)
			if prunes {
				cluster.prune(func(string) bool { return true })
			}
		}

		if cluster.IntN(2) == 0 { // Now some have names that belong to another one.
			cluster.zones = cluster.pick(cluster.possibleZones, 1+cluster.IntN(4))
		}

		names, purposes := map[string]string{}, map[string]string{}
		for pass := range 10 {
			if samePolicy {
				cluster.hosts, cluster.max = cluster.pick(cluster.possibleHosts, cluster.IntN(12)), cluster.IntN(6)
			} else {
				cluster.change()
			}
			in := cluster.input()
			in.DiscoveryComplete = cluster.IntN(4) != 0
			renewal := cluster.IntN(3) == 0
			for i := range in.Existing {
				if have := &in.Existing[i]; !have.Gone {
					if renewal {
						have.RenewalTime = in.Now
					}
					switch cluster.IntN(8) {
					case 0: // Somebody deleted the sync resource,
						have.Issued = nil
					case 1: // or the Certificate,
						have.DNSNames, have.RenewalTime = nil, time.Time{}
					case 2: // or both. For one that is not in use, that means to give up its name.
						if have.Required {
							*have = domain.ExistingCertificate{
								Name: have.Name, Covers: have.Covers, Required: true, InSecret: have.InSecret,
								Gone: true, NotAfter: cluster.expires[have.Name],
							}
						}
					}
				}
			}

			got := plan(t, in)
			for _, cert := range got.Certificates {
				if name := names[cert.Covers]; samePolicy && name != "" && name != cert.Name {
					t.Fatalf("seed %d, pass %d: the certificate for %s was called %s, now %s", seed, pass, cert.Covers, name, cert.Name)
				}
				if purpose := purposes[cert.Name]; samePolicy && purpose != "" && purpose != cert.Covers {
					t.Fatalf("seed %d, pass %d: %s was for %s, now it is for %s", seed, pass, cert.Name, purpose, cert.Covers)
				}
				names[cert.Covers], purposes[cert.Name] = cert.Name, cert.Covers

				for _, dnsName := range cluster.certificates[cert.Name] {
					if !renewal && cluster.allows(dnsName) && !serves(cert.AllNames(), dnsName) {
						t.Fatalf("seed %d, pass %d: %s has lost %s, and it was not renewed", seed, pass, cert.Name, dnsName)
					}
				}
			}
			cluster.apply(got)
			if prunes {
				cluster.prune(func(name string) bool {
					return slices.ContainsFunc(got.Orphans, func(o domain.Orphan) bool { return o.Name == name && o.Removable })
				})
			}
		}
	}
}
