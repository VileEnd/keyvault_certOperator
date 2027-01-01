package domain_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

var now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// served is a healthy certificate with these names, far from its renewal.
func served(name string, dnsNames ...string) domain.ExistingCertificate {
	return domain.ExistingCertificate{
		Name: name, DNSNames: dnsNames, Issued: dnsNames, RenewalTime: now.AddDate(0, 0, 30),
	}
}

func plan(t *testing.T, in domain.PlanInput) domain.Plan {
	t.Helper()
	if in.Now.IsZero() {
		in.Now = now
	}
	plan, err := domain.BuildPlan(in)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	return plan
}

// A route that is gone for a moment used to take its name off the certificate at
// once, and the listener that serves it got a certificate without that name.
func TestBuildPlanKeepsAServedNameUntilTheRenewal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		change     func(*domain.ExistingCertificate)
		incomplete bool
		kept       bool
	}{
		{"far from the renewal", func(*domain.ExistingCertificate) {}, false, true},
		{"two hours before the renewal", func(c *domain.ExistingCertificate) { c.RenewalTime = now.Add(2 * time.Hour) }, false, true},
		{"half an hour before the renewal", func(c *domain.ExistingCertificate) { c.RenewalTime = now.Add(30 * time.Minute) }, false, false},
		{"after a renewal that keeps failing", func(c *domain.ExistingCertificate) { c.RenewalTime = now.AddDate(0, 0, -3) }, false, false},
		{"while the renewal is running", func(c *domain.ExistingCertificate) {
			c.RenewalTime, c.IssuingSince = now.Add(-5*time.Minute), now.Add(-5*time.Minute)
		}, false, true},
		{"when the running renewal has left it out", func(c *domain.ExistingCertificate) {
			c.DNSNames, c.RenewalTime, c.IssuingSince = []string{"*.x.com"}, now, now
		}, false, false},
		{"when an issuance is stuck", func(c *domain.ExistingCertificate) { c.IssuingSince = now.Add(-61 * time.Minute) }, false, false},
		{"when a stuck issuance has just gone on without a new name", func(c *domain.ExistingCertificate) {
			c.IssuingSince, c.ReadySince = now.Add(-61*time.Minute), now.Add(-time.Minute)
		}, false, true},
		{"when it is stuck without the new name as well", func(c *domain.ExistingCertificate) {
			c.IssuingSince, c.ReadySince = now.Add(-122*time.Minute), now.Add(-61*time.Minute)
		}, false, false},
		{"when an issuance failed", func(c *domain.ExistingCertificate) { c.Failed = true }, false, false},
		{"when the next try is running", func(c *domain.ExistingCertificate) { c.Failed, c.IssuingSince = true, now }, false, true},
		{"when cert-manager has not seen the last change yet", func(c *domain.ExistingCertificate) { c.Failed, c.Behind = true, true }, false, true},
		{"when a renewal is about to begin without a new name", func(c *domain.ExistingCertificate) {
			c.RenewalTime, c.ReadySince = now.AddDate(0, 0, -3), now
		}, false, true},
		{"when a new name is stuck and is gone as well", func(c *domain.ExistingCertificate) {
			c.DNSNames, c.IssuingSince = []string{"*.a.x.com", "*.new.x.com", "*.x.com"}, now.Add(-61*time.Minute)
		}, false, true},
		{"when a new name was refused at the renewal and is gone as well", func(c *domain.ExistingCertificate) {
			c.DNSNames, c.Failed, c.RenewalTime = []string{"*.a.x.com", "*.new.x.com", "*.x.com"}, true, now
		}, false, true},
		{"when the renewal is not known", func(c *domain.ExistingCertificate) { c.RenewalTime = time.Time{} }, false, true},
		{"when it never got into Key Vault", func(c *domain.ExistingCertificate) {
			c.Issued, c.InSecret = []string{"*.x.com"}, []string{"*.a.x.com", "*.x.com"}
		}, false, false},
		// Then nobody can say what is in Key Vault, and the Secret comes closest.
		{"when the sync resource was deleted", func(c *domain.ExistingCertificate) { c.Issued, c.InSecret = nil, c.Issued }, false, true},
		{"when the Certificate was deleted", func(c *domain.ExistingCertificate) { c.DNSNames = nil }, false, true},
		{"when both are gone", func(c *domain.ExistingCertificate) { *c = left(c.Name, c.Issued...) }, false, true},
		{"at the renewal, when discovery may have missed it", func(c *domain.ExistingCertificate) { c.RenewalTime = now }, true, true},
		{"after a failure, when discovery may have missed it", func(c *domain.ExistingCertificate) { c.Failed = true }, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-x-com", "*.a.x.com", "*.x.com")
			tc.change(&have)

			got := plan(t, domain.PlanInput{
				Hosts: []string{"app.x.com"}, Zones: []string{"x.com"},
				Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: !tc.incomplete,
			}).Certificates[0]

			// What it is planned for never contains the name: nothing routes it.
			if want := []string{"*.x.com"}; !slices.Equal(got.DNSNames, want) {
				t.Errorf("planned names = %v, want %v", got.DNSNames, want)
			}
			if kept := slices.Contains(got.KeptNames, "*.a.x.com"); kept != tc.kept {
				t.Errorf("kept = %v, want %v", kept, tc.kept)
			}
			if carried := slices.Contains(got.AllNames(), "*.a.x.com"); carried != tc.kept {
				t.Errorf("on the certificate = %v, want %v", carried, tc.kept)
			}
		})
	}
}

// If the CA refuses to add a name, a name that nothing routes may be the reason as well, and it
// leaves. But if the new name leaves by itself, the certificate can stay as it is.
func TestBuildPlanLeavesOutANameWithoutARouteWhenAnotherOneFails(t *testing.T) {
	t.Parallel()
	have := served("wildcard-x-com", "*.a.x.com", "*.x.com")
	have.DNSNames, have.Failed = []string{"*.a.x.com", "*.new.x.com", "*.x.com"}, true
	for _, tc := range []struct{ hosts, want []string }{
		{[]string{"app.x.com", "app.new.x.com"}, []string{"*.new.x.com", "*.x.com"}},
		{[]string{"app.x.com"}, []string{"*.a.x.com", "*.x.com"}},
	} {
		got := plan(t, domain.PlanInput{
			Hosts: tc.hosts, Zones: []string{"x.com"}, Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
		}).Certificates[0]
		if names := got.AllNames(); got.Name != have.Name || !slices.Equal(names, tc.want) {
			t.Errorf("with %v, %s asks for %v, want %v", tc.hosts, got.Name, names, tc.want)
		}
	}
}

// A new zone inside an old one, or another grouping, moves names to another
// certificate. The listener still uses the old one until a person changes that,
// so the names stay on both, whatever the renewal does.
func TestBuildPlanKeepsARoutedNameWhereItWas(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   domain.PlanInput
	}{
		{"a zone is split", domain.PlanInput{Zones: []string{"x.com", "b.x.com"}}},
		{"one certificate per wildcard", domain.PlanInput{Zones: []string{"x.com"}, Grouping: domain.GroupingPerWildcard}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-x-com", "*.b.x.com", "*.x.com")
			have.RenewalTime = now
			tc.in.Hosts = []string{"app.x.com", "app.b.x.com"}
			tc.in.Existing = []domain.ExistingCertificate{have}
			tc.in.DiscoveryComplete = true

			certs := plan(t, tc.in).Certificates
			if names := requestNames(certs); !slices.Equal(names, []string{"wildcard-b-x-com", "wildcard-x-com"}) {
				t.Fatalf("certificates = %v", names)
			}
			if got := certs[1].KeptNames; !slices.Equal(got, []string{"*.b.x.com"}) {
				t.Errorf("kept names = %v, want *.b.x.com", got)
			}
			if got := certs[0].KeptNames; len(got) != 0 {
				t.Errorf("the new certificate keeps %v, want nothing", got)
			}
		})
	}
}

// Another zone can ask for another name for the same hostname. The old one is still good
// for it, and the listener still uses that.
func TestBuildPlanKeepsANameThatIsGoodForARoutedHostname(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		have domain.ExistingCertificate
		in   domain.PlanInput
		kept []string
	}{
		{"the hostname gets a zone of its own", served("wildcard-x-com", "*.a.x.com", "*.x.com"), domain.PlanInput{
			Hosts: []string{"app.a.x.com", "shop.x.com"}, Zones: []string{"x.com", "shop.x.com"},
		}, []string{"*.x.com"}},
		{"no CA issues what the hostname needs now", served("wildcard-x-com", "*.a.x.com", "*.x.com"), domain.PlanInput{
			Hosts: []string{"app.a.x.com", "pr--42.x.com"}, Zones: []string{"x.com", "pr--42.x.com"},
		}, []string{"*.x.com"}},
		{"the zone gets wider", served("wildcard-shop-x-com", "*.shop.x.com", "shop.x.com"), domain.PlanInput{
			Hosts: []string{"www.shop.x.com", "shop.x.com"}, Zones: []string{"x.com"}, Grouping: domain.GroupingPerWildcard,
		}, []string{"shop.x.com"}},
		{"another hostname is no reason", served("wildcard-x-com", "*.a.x.com", "*.x.com"), domain.PlanInput{
			Hosts: []string{"app.a.x.com", "www.shop.x.com", "x.com"}, Zones: []string{"x.com", "shop.x.com"},
		}, nil},
		{"neither is another wildcard", served("wildcard-x-com", "*.a.x.com", "*.x.com"), domain.PlanInput{
			Hosts: []string{"app.a.x.com", "*.shop.x.com"}, Zones: []string{"x.com", "shop.x.com"},
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.have.RenewalTime = now
			tc.in.Existing, tc.in.DiscoveryComplete = []domain.ExistingCertificate{tc.have}, true
			got := plan(t, tc.in).Certificates
			i := slices.IndexFunc(got, func(cert domain.CertificateRequest) bool { return cert.Name == tc.have.Name })
			if i < 0 || !slices.Equal(got[i].KeptNames, tc.kept) {
				t.Errorf("certificates = %+v, want %s to keep %v", got, tc.have.Name, tc.kept)
			}
		})
	}
}

// In a wider zone, "*.x.com" is planned for "shop.x.com". Let's Encrypt refuses a certificate
// with both, and the wildcard is enough.
func TestBuildPlanTradesANameForItsWildcard(t *testing.T) {
	t.Parallel()
	both := []string{"*.shop.x.com", "*.x.com", "shop.x.com"}
	tests := []struct {
		name   string
		change func(*domain.ExistingCertificate)
		want   []string
	}{
		{"the wildcard is new", func(*domain.ExistingCertificate) {}, []string{"*.shop.x.com", "*.x.com"}},
		// Other CAs do that.
		{"the certificate has both", func(c *domain.ExistingCertificate) { c.DNSNames, c.Issued = both, both }, both},
		{"it has both and is renewed", func(c *domain.ExistingCertificate) {
			c.DNSNames, c.Issued, c.RenewalTime = both, both, now
		}, []string{"*.shop.x.com", "*.x.com"}},
		{"the CA refuses the wildcard", func(c *domain.ExistingCertificate) {
			c.DNSNames, c.InSecret, c.RenewalFailed = []string{"*.shop.x.com", "*.x.com"}, c.Issued, true
			c.RenewalTime, c.NotAfter = now.AddDate(0, 0, -16), now.AddDate(0, 0, 14)
		}, []string{"*.shop.x.com", "shop.x.com"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-shop-x-com", "*.shop.x.com", "shop.x.com")
			have.RenewalTime = now.AddDate(0, 0, 40)
			tc.change(&have)
			got := plan(t, domain.PlanInput{
				Hosts: []string{"www.shop.x.com", "shop.x.com"}, Zones: []string{"x.com"},
				Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
			}).Certificates
			if len(got) != 1 || got[0].Name != have.Name || !slices.Equal(got[0].AllNames(), tc.want) {
				t.Errorf("certificates = %+v, want %s to ask for %v", got, have.Name, tc.want)
			}
		})
	}
}

// If nothing routes "shop.x.com" for a moment, the certificate does not need "*.x.com" any more.
// Unless that has been issued by now, the listener still uses the name itself.
func TestBuildPlanTakesBackANameThatItsWildcardReplaces(t *testing.T) {
	t.Parallel()
	inUse, asksFor := []string{"*.shop.x.com", "shop.x.com"}, []string{"*.shop.x.com", "*.x.com"}
	tests := []struct {
		name       string
		change     func(*domain.ExistingCertificate)
		incomplete bool
		want       []string
	}{
		{"the issuance is running", func(c *domain.ExistingCertificate) { c.IssuingSince = now.Add(-time.Minute) }, false, inUse},
		{"the CA refuses the wildcard", func(c *domain.ExistingCertificate) { c.Failed = true }, false, inUse},
		{"it refuses the wildcard, and discovery may have missed the route", func(c *domain.ExistingCertificate) {
			c.Failed, c.RenewalTime = true, now
		}, true, inUse},
		{"it is time for the renewal", func(c *domain.ExistingCertificate) { c.RenewalTime = now }, false, inUse[:1]},
		{"the wildcard is not in Key Vault yet", func(c *domain.ExistingCertificate) { c.InSecret = asksFor }, false, inUse},
		{"the wildcard is in use", func(c *domain.ExistingCertificate) { c.Issued, c.InSecret = asksFor, asksFor }, false, asksFor},
		{"both are in use, and the renewal leaves the name out", func(c *domain.ExistingCertificate) {
			c.Issued = []string{"*.shop.x.com", "*.x.com", "shop.x.com"}
			c.IssuingSince, c.RenewalTime = now, now
		}, false, asksFor},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-shop-x-com", inUse...)
			have.DNSNames, have.InSecret = asksFor, inUse
			tc.change(&have)
			cert := plan(t, domain.PlanInput{
				Hosts: []string{"www.shop.x.com"}, Zones: []string{"x.com"},
				Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: !tc.incomplete,
			}).Certificates[0]
			if cert.Name != have.Name || !slices.Equal(cert.AllNames(), tc.want) {
				t.Errorf("%s asks for %v, want %v", cert.Name, cert.AllNames(), tc.want)
			}
		})
	}
}

// The listener needs that wildcard from now on. So it comes before any other new name if the
// certificate is full, also before one that is being ordered.
func TestBuildPlanHasAPlaceForTheWildcardOfANameInUse(t *testing.T) {
	t.Parallel()
	others := wildcards(domain.MaxDNSNamesPerCertificate-2, "z.shop.x.com")
	healthy := served("wildcard-z-shop-x-com", append([]string{"*.old.x.com", "z.shop.x.com"}, others...)...)
	ordering := func(names ...string) domain.ExistingCertificate {
		have := healthy
		have.DNSNames, have.IssuingSince = append(names, others...), now
		return have
	}
	refused := ordering("*.new.x.com", "*.shop.x.com")
	refused.Failed, refused.RenewalTime, refused.IssuingSince = true, now, time.Time{}
	behind := ordering("*.new.x.com", "*.shop.x.com") // Key Vault has an older one.
	behind.InSecret = append([]string{"*.old.x.com"}, others...)
	tests := []struct {
		name  string
		have  domain.ExistingCertificate
		host  string
		waits string
	}{
		{"nothing is being ordered", healthy, "z.shop.x.com", "*.new.x.com"},
		{"a new name is being ordered", ordering("*.new.x.com", "z.shop.x.com"), "z.shop.x.com", "*.new.x.com"},
		{"it was left out, because its route was gone", ordering("*.new.x.com", "*.old.x.com"), "z.shop.x.com", "*.new.x.com"},
		{"the CA refuses the new name", refused, "z.shop.x.com", "*.new.x.com"},
		{"the newest certificate does not have it any more", behind, "z.shop.x.com", "*.new.x.com"},
		{"its route is gone, and another hostname needs the wildcard", ordering("*.new.x.com", "*.old.x.com"), "y.shop.x.com", "*.shop.x.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := plan(t, domain.PlanInput{
				Hosts: append([]string{"app.new.x.com", "app.old.x.com", tc.host}, others...), Zones: []string{"x.com"},
				Existing: []domain.ExistingCertificate{tc.have}, DiscoveryComplete: true,
			})
			if names := got.Certificates[0].AllNames(); len(names) != domain.MaxDNSNamesPerCertificate {
				t.Errorf("%s asks for %d names, want %d", got.Certificates[0].Name, len(names), domain.MaxDNSNamesPerCertificate)
			}
			if want := []domain.SkippedHost{{Host: tc.waits, Reason: domain.ReasonMaxDNSNames}}; !slices.Equal(got.Skipped, want) {
				t.Errorf("skipped = %v, want %v", got.Skipped, want)
			}
		})
	}
}

// "a.shop.x.com" is a zone now, and its certificate still has "*.shop.x.com", because the
// listener of another hostname uses that. The wildcard is good for the zone's own name too.
// Status lists that all the same, because Terraform makes the listeners from it.
func TestBuildPlanListsANameThatAKeptWildcardIsGoodFor(t *testing.T) {
	t.Parallel()
	hosts := []string{"app.a.shop.x.com", "a.shop.x.com", "www.shop.x.com"}
	planned := []string{"*.a.shop.x.com", "a.shop.x.com"}
	tests := []struct {
		name   string
		hosts  []string
		change func(*domain.ExistingCertificate)
		asks   []string
		skips  int
	}{
		{"the zone is new", hosts, func(*domain.ExistingCertificate) {}, []string{"*.a.shop.x.com", "*.shop.x.com"}, 0},
		{"an older version asks for the name, and the CA refuses it", hosts, func(c *domain.ExistingCertificate) {
			c.DNSNames, c.Failed = append([]string{"*.shop.x.com"}, planned...), true
		}, []string{"*.a.shop.x.com", "*.shop.x.com"}, 0},
		{"it is renewed", hosts, func(c *domain.ExistingCertificate) { c.RenewalTime = now }, []string{"*.a.shop.x.com", "*.shop.x.com"}, 0},
		{"it is renewed, and nothing else needs the wildcard", hosts[:2], func(c *domain.ExistingCertificate) {
			c.RenewalTime = now
		}, planned, 0},
		// The name itself may be the reason, and the wildcard has been issued before.
		{"it runs out", hosts, runsOut, []string{"*.a.shop.x.com", "*.shop.x.com"}, 0},
		{"it runs out with a new name", append([]string{"app.new.a.shop.x.com"}, hosts...), runsOut, []string{"*.a.shop.x.com", "*.shop.x.com"}, 1},
		{"it runs out, and nothing else needs the wildcard", hosts[:2], runsOut, []string{"*.a.shop.x.com", "*.shop.x.com"}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-a-shop-x-com", "*.a.shop.x.com", "*.shop.x.com")
			have.Covers, have.InSecret = "zone:a.shop.x.com", have.Issued
			tc.change(&have)
			got := plan(t, domain.PlanInput{
				Hosts: tc.hosts, Zones: []string{"shop.x.com", "a.shop.x.com"},
				Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
			})
			cert := got.Certificates[0]
			if cert.Name != have.Name || !slices.Equal(cert.DNSNames, planned) || !slices.Equal(cert.AllNames(), tc.asks) {
				t.Errorf("%s asks for %v and lists %v, want %v and %v", cert.Name, cert.AllNames(), cert.DNSNames, tc.asks, planned)
			}
			if len(got.Skipped) != tc.skips {
				t.Errorf("skipped = %v, want %d", got.Skipped, tc.skips)
			}
		})
	}
}

// runsOut makes a certificate one that cannot be renewed, and halfway to its expiry.
func runsOut(c *domain.ExistingCertificate) {
	c.RenewalFailed, c.RenewalTime, c.NotAfter = true, now.AddDate(0, 0, -16), now.AddDate(0, 0, 14)
}

// A name that moved to another certificate stays on the old one as well, and so does
// one that a doubtful pass did not see. If the CA refuses it, it must not take all the
// other names down with it.
func TestBuildPlanGivesUpKeptNamesBeforeTheCertificateExpires(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(*domain.ExistingCertificate)
		kept   bool
	}{
		{"renewals failed for half of the time that was left", func(c *domain.ExistingCertificate) { c.RenewalFailed = true }, false},
		{"a renewal is stuck", func(c *domain.ExistingCertificate) { c.IssuingSince = now.Add(-61 * time.Minute) }, false},
		{"there is still time", func(c *domain.ExistingCertificate) {
			c.RenewalFailed, c.RenewalTime, c.NotAfter = true, now.AddDate(0, 0, -14), now.AddDate(0, 0, 16)
		}, true},
		// The cluster was switched off, or cert-manager was.
		{"nobody has tried yet", func(*domain.ExistingCertificate) {}, true},
		{"a renewal has just begun", func(c *domain.ExistingCertificate) { c.IssuingSince = now.Add(-time.Minute) }, true},
		{"the expiry is not known", func(c *domain.ExistingCertificate) { c.RenewalFailed, c.NotAfter = true, time.Time{} }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-x-com", "*.b.x.com", "*.unseen.x.com", "*.x.com")
			have.RenewalTime, have.NotAfter = now.AddDate(0, 0, -16), now.AddDate(0, 0, 14)
			tc.change(&have)

			certs := plan(t, domain.PlanInput{
				Hosts: []string{"app.x.com", "app.b.x.com"}, Zones: []string{"x.com", "b.x.com"},
				Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: false,
			}).Certificates
			var want []string
			if tc.kept {
				want = []string{"*.b.x.com", "*.unseen.x.com"}
			}
			if got := certs[1].KeptNames; certs[1].Name != "wildcard-x-com" || !slices.Equal(got, want) {
				t.Errorf("%s keeps %v, want %v", certs[1].Name, got, want)
			}
		})
	}
}

// A hostname comes from whoever may create an Ingress. If the CA cannot issue the name for
// it, the zone's certificate has to be renewed without that name.
func TestBuildPlanLeavesOutANewNameBeforeTheCertificateExpires(t *testing.T) {
	t.Parallel()
	in := domain.PlanInput{
		Hosts: []string{"app.x.com", "app.new.x.com", "x.com"}, Zones: []string{"x.com"}, DiscoveryComplete: true,
	}
	all := []string{"*.new.x.com", "*.x.com", "x.com"}
	tests := []struct {
		name     string
		grouping domain.Grouping
		change   func(*domain.ExistingCertificate)
		want     []string
	}{
		{"it runs out", "", func(*domain.ExistingCertificate) {}, []string{"*.x.com"}},
		{"it runs out, one certificate per wildcard", domain.GroupingPerWildcard, func(*domain.ExistingCertificate) {}, []string{"*.x.com"}},
		{"there is still time", "", func(c *domain.ExistingCertificate) { c.NotAfter = now.AddDate(0, 0, 40) }, all},
		{"nothing failed", "", func(c *domain.ExistingCertificate) { c.RenewalFailed = false }, all},
		{"only the Secret says what is in use", "", func(c *domain.ExistingCertificate) {
			c.Issued, c.InSecret = nil, []string{"*.x.com"}
		}, []string{"*.x.com"}},
		{"none of the names is in use", "", func(c *domain.ExistingCertificate) { c.Issued = []string{"*.old.x.com"} }, all},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-x-com", all...)
			have.Issued, have.RenewalFailed = []string{"*.x.com"}, true
			have.RenewalTime, have.NotAfter = now.AddDate(0, 0, -16), now.AddDate(0, 0, 14)
			tc.change(&have)
			in := in
			in.Existing, in.Grouping = []domain.ExistingCertificate{have}, tc.grouping

			got := plan(t, in)
			i := slices.IndexFunc(got.Certificates, func(cert domain.CertificateRequest) bool { return cert.Name == have.Name })
			if names := got.Certificates[i].AllNames(); !slices.Equal(names, tc.want) {
				t.Errorf("it asks for %v, want %v", names, tc.want)
			}
			// Nothing is dropped silently.
			var planned []string
			for _, cert := range got.Certificates {
				planned = append(planned, cert.DNSNames...)
			}
			for _, skipped := range got.Skipped {
				if skipped.Reason != domain.ReasonNotRenewed {
					t.Errorf("%s is skipped with the reason %q", skipped.Host, skipped.Reason)
				}
				planned = append(planned, skipped.Host)
			}
			if slices.Sort(planned); !slices.Equal(planned, all) {
				t.Errorf("planned or skipped are %v, want %v", planned, all)
			}
		})
	}
}

// With each change of the names, cert-manager begins again. So while the CA works on them they stay,
// and somebody whose routes change all the time cannot keep the others from their renewal.
func TestBuildPlanLeavesTheNamesAloneWhileTheCAWorks(t *testing.T) {
	t.Parallel()
	all := []string{"*.old.x.com", "*.x.com"}
	minutes := func(ago int) time.Time { return now.Add(-time.Duration(ago) * time.Minute) }
	tests := []struct {
		name    string
		issuing int // minutes ago
		change  func(*domain.ExistingCertificate)
		hosts   []string
		want    []string
		waiting []string
	}{
		{"a new hostname waits", 6, nil, []string{"app.x.com", "app.old.x.com", "app.new.x.com"}, all, []string{"*.new.x.com"}},
		{"a hostname that goes stays on it", 6, nil, []string{"app.x.com"}, all, nil},
		{"one that was never issued stays as well", 6, func(c *domain.ExistingCertificate) { c.Issued = []string{"*.x.com"} },
			[]string{"app.x.com"}, all, nil},
		{"one goes and one comes", 6, nil, []string{"app.x.com", "app.new.x.com"}, all, []string{"*.new.x.com"}},
		{"it has only just begun", 4, nil, []string{"app.x.com", "app.old.x.com", "app.new.x.com"},
			[]string{"*.new.x.com", "*.old.x.com", "*.x.com"}, nil},
		{"it has only just begun, but has changed a moment ago", 4, func(c *domain.ExistingCertificate) {
			c.NameChanges = []time.Time{minutes(3), now.Add(-59 * time.Second)}
		}, []string{"app.x.com", "app.new.x.com"}, all, []string{"*.new.x.com"}},
		{"it takes too long", 61, nil, []string{"app.x.com", "app.new.x.com"}, []string{"*.new.x.com", "*.x.com"}, nil},
		{"it takes too long, but has begun again", 61, func(c *domain.ExistingCertificate) { c.NameChanges = []time.Time{minutes(59)} },
			[]string{"app.x.com", "app.new.x.com"}, all, []string{"*.new.x.com"}},
		{"somebody wrote a time in the future", 61, func(c *domain.ExistingCertificate) { c.NameChanges = []time.Time{minutes(-600)} },
			[]string{"app.x.com", "app.new.x.com"}, []string{"*.new.x.com", "*.x.com"}, nil},
		{"cert-manager has not seen the change yet", 0, func(c *domain.ExistingCertificate) {
			c.IssuingSince, c.Behind, c.NameChanges = time.Time{}, true, []time.Time{minutes(6)}
		}, []string{"app.x.com", "app.new.x.com"}, all, []string{"*.new.x.com"}},
		{"nothing is issued", 0, func(c *domain.ExistingCertificate) {
			c.IssuingSince, c.NameChanges = time.Time{}, []time.Time{minutes(6)}
		},
			[]string{"app.x.com", "app.new.x.com"}, []string{"*.new.x.com", "*.x.com"}, nil},
		{"a name in use comes back", 6, func(c *domain.ExistingCertificate) { c.Issued = []string{"*.back.x.com", "*.x.com"} },
			[]string{"app.x.com", "app.back.x.com"}, []string{"*.back.x.com", "*.old.x.com", "*.x.com"}, nil},
		{"a name in use comes back, although the CA got stuck", 61, func(c *domain.ExistingCertificate) {
			c.Issued, c.NameChanges = []string{"*.back.x.com", "*.x.com"}, []time.Time{minutes(6)}
		}, []string{"app.x.com", "app.back.x.com"}, []string{"*.back.x.com", "*.old.x.com", "*.x.com"}, nil},
		{"it has the wildcard for a new name", 6, func(c *domain.ExistingCertificate) {
			c.DNSNames = []string{"*.x.com"}
			c.Issued = c.DNSNames
		}, []string{"other.x.com"}, []string{"*.x.com"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-x-com", all...)
			have.RenewalTime, have.NotAfter, have.IssuingSince = now.AddDate(0, 0, -1), now.AddDate(0, 0, 29), minutes(tc.issuing)
			if tc.change != nil {
				tc.change(&have)
			}
			got := plan(t, domain.PlanInput{
				Hosts: tc.hosts, Zones: []string{"x.com"}, DiscoveryComplete: true, Existing: []domain.ExistingCertificate{have},
			})
			if len(got.Certificates) != 1 || !slices.Equal(got.Certificates[0].AllNames(), tc.want) {
				t.Errorf("it asks for %+v, want %v", got.Certificates, tc.want)
			}
			var waiting []string
			for _, skipped := range got.Skipped {
				if skipped.Reason != domain.ReasonOrdering {
					t.Errorf("%s is skipped with the reason %q", skipped.Host, skipped.Reason)
				}
				waiting = append(waiting, skipped.Host)
			}
			if !slices.Equal(waiting, tc.waiting) {
				t.Errorf("%v wait, want %v", waiting, tc.waiting)
			}
		})
	}
}

// Each new name is a new certificate at the CA, which issues only so many for a domain. So they
// have to wait if there have been many, but nothing else does.
func TestBuildPlanLimitsHowOftenNamesChange(t *testing.T) {
	t.Parallel()
	all := []string{"*.old.x.com", "*.x.com"}
	hosts := []string{"app.x.com", "app.new.x.com"}
	changes := func(count int, since time.Duration) (times []time.Time) {
		for i := range count {
			times = append(times, now.Add(-since+time.Duration(i)*time.Minute))
		}
		return times
	}
	tests := []struct {
		name   string
		change func(*domain.ExistingCertificate)
		hosts  []string
		want   []string
		waits  bool
	}{
		{"ten in a day", nil, hosts, all, true},
		{"nine in a day", func(c *domain.ExistingCertificate) { c.NameChanges = c.NameChanges[1:] },
			hosts, []string{"*.new.x.com", "*.old.x.com", "*.x.com"}, false},
		{"the first of ten is a day ago", func(c *domain.ExistingCertificate) { c.NameChanges = changes(10, 24*time.Hour) },
			hosts, []string{"*.new.x.com", "*.old.x.com", "*.x.com"}, false},
		{"somebody wrote times in the future", func(c *domain.ExistingCertificate) { c.NameChanges = changes(10, -time.Hour) },
			hosts, []string{"*.new.x.com", "*.old.x.com", "*.x.com"}, false},
		{"it is renewed anyway", func(c *domain.ExistingCertificate) { c.RenewalTime = now.Add(time.Minute) },
			hosts, []string{"*.new.x.com", "*.x.com"}, false},
		{"it is renewed anyway, but has changed less than an hour ago", func(c *domain.ExistingCertificate) {
			c.RenewalTime, c.NameChanges = now.Add(time.Minute), changes(10, 68*time.Minute)
		}, hosts, all, true},
		{"it was never issued, and has changed less than an hour ago", func(c *domain.ExistingCertificate) {
			c.Failed, c.Issued, c.InSecret = true, nil, nil
			c.RenewalTime, c.NameChanges = now.Add(-2*time.Hour), changes(10, 68*time.Minute)
		}, hosts, all, true},
		{"a name may be the reason for a failure", func(c *domain.ExistingCertificate) {
			c.Failed, c.DNSNames = true, []string{"*.bad.x.com", "*.old.x.com", "*.x.com"}
		}, []string{"app.x.com", "app.old.x.com"}, all, false},
		{"another name does not get the place of one that failed", func(c *domain.ExistingCertificate) {
			c.Failed, c.DNSNames = true, []string{"*.bad.x.com", "*.old.x.com", "*.x.com"}
		}, []string{"app.x.com", "app.old.x.com", "app.new.x.com"}, all, true},
		{"all names of one that was never issued are others now", func(c *domain.ExistingCertificate) {
			c.Failed, c.DNSNames, c.Issued, c.InSecret = true, []string{"*.bad.x.com"}, nil, nil
			c.RenewalTime, c.NotAfter = time.Time{}, time.Time{}
		}, []string{"app.new.x.com"}, []string{"*.new.x.com"}, false},
		{"a name in use comes back", func(c *domain.ExistingCertificate) { c.DNSNames = []string{"*.x.com"} },
			[]string{"app.x.com", "app.old.x.com"}, all, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			have := served("wildcard-x-com", all...)
			have.RenewalTime, have.NotAfter, have.NameChanges = now.AddDate(0, 0, 60), now.AddDate(0, 0, 90), changes(10, 23*time.Hour)
			if tc.change != nil {
				tc.change(&have)
			}
			got := plan(t, domain.PlanInput{
				Hosts: tc.hosts, Zones: []string{"x.com"}, DiscoveryComplete: true, Existing: []domain.ExistingCertificate{have},
			})
			if names := got.Certificates[0].AllNames(); !slices.Equal(names, tc.want) {
				t.Errorf("it asks for %v, want %v", names, tc.want)
			}
			if waits := got.SkipCounts[domain.ReasonChangesTooOften] == 1; waits != tc.waits || got.SkipCounts.Total() > 1 {
				t.Errorf("skipped = %+v, want that the new name waits: %v", got.Skipped, tc.waits)
			}
		})
	}
}

// A name in use comes back at once, and that is a new order. Somebody could let one after the other
// come back. So a new name that the CA may refuse leaves with the first of them, once the
// certificate runs out.
func TestBuildPlanLeavesANewNameOutWhenOneInUseComesBack(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                        string
		asksFor, inUse, hosts, want []string
	}{
		{"one comes back", []string{"*.bad.x.com", "*.x.com"}, []string{"*.b.x.com", "*.x.com"},
			[]string{"app.x.com", "a.b.x.com", "a.bad.x.com"}, []string{"*.b.x.com", "*.x.com"}},
		{"none comes back", []string{"*.bad.x.com", "*.x.com"}, []string{"*.x.com"},
			[]string{"app.x.com", "a.bad.x.com"}, []string{"*.bad.x.com", "*.x.com"}},
		{"the new one was good for another in use", []string{"*.x.com"}, []string{"shop.x.com", "x.com"},
			[]string{"shop.x.com", "x.com", "other.x.com"}, []string{"shop.x.com", "x.com"}},
	} {
		have := served("wildcard-x-com", tc.inUse...)
		have.DNSNames, have.Failed, have.RenewalFailed = tc.asksFor, true, true
		have.RenewalTime, have.NotAfter = now.Add(-5*time.Hour), now.Add(3*time.Hour)
		for i := range 10 {
			have.NameChanges = append(have.NameChanges, now.Add(time.Duration(10*i-120)*time.Minute))
		}
		got := plan(t, domain.PlanInput{
			Hosts: tc.hosts, Zones: []string{"x.com"}, DiscoveryComplete: true, Existing: []domain.ExistingCertificate{have},
		})
		if names := got.Certificates[0].AllNames(); !slices.Equal(names, tc.want) {
			t.Errorf("%s: it asks for %v, want %v", tc.name, names, tc.want)
		}
	}
}

// Somebody who changes a hostname again and again gets a new certificate each time. So those
// that are not planned any more go on counting for a day.
func TestBuildPlanCountsTheNewCertificatesOfADay(t *testing.T) {
	t.Parallel()
	in := domain.PlanInput{
		Zones: []string{"x.com"}, MaxCertificates: 3, Grouping: domain.GroupingPerWildcard, DiscoveryComplete: true,
		Hosts: []string{"app.old.x.com", "app.new-a.x.com", "app.new-b.x.com"},
	}
	old, unused := served("wildcard-old-x-com", "*.old.x.com"), served("wildcard-unused-x-com", "*.unused.x.com")
	old.Created = now.AddDate(0, -1, 0)
	for _, tc := range []struct {
		name      string
		change    func(*domain.ExistingCertificate)
		planned   int
		removable bool
	}{
		{"an hour old", func(c *domain.ExistingCertificate) { c.Created = now.Add(-time.Hour) }, 2, false},
		{"a day old", func(c *domain.ExistingCertificate) { c.Created = now.Add(-24 * time.Hour) }, 3, true},
		{"nobody knows how old", func(*domain.ExistingCertificate) {}, 3, true},
		{"only its Secret is left", func(c *domain.ExistingCertificate) { c.Created, c.Gone = now.Add(-time.Hour), true }, 3, false},
		{"its zone is gone", func(c *domain.ExistingCertificate) {
			c.Created, c.DNSNames, c.Issued = now.Add(-time.Hour), []string{"*.y.com"}, []string{"*.y.com"}
		}, 3, true},
	} {
		have := unused
		tc.change(&have)
		in.Existing = []domain.ExistingCertificate{old, have}
		got := plan(t, in)
		if len(got.Certificates) != tc.planned || got.SkipCounts[domain.ReasonMaxCertificates] != 3-tc.planned {
			t.Errorf("%s: %d certificates are planned, skipped %+v; want %d", tc.name, len(got.Certificates), got.Skipped, tc.planned)
		}
		if !slices.ContainsFunc(got.Certificates, func(c domain.CertificateRequest) bool { return c.Name == old.Name }) {
			t.Errorf("%s: the one in use is not planned", tc.name)
		}
		if removable := slices.ContainsFunc(got.Orphans, func(o domain.Orphan) bool { return o.Removable }); removable != tc.removable {
			t.Errorf("%s: orphans = %+v, want removable: %v", tc.name, got.Orphans, tc.removable)
		}
	}

	// The limit never turns away what exists, however many unused ones there are.
	in.Existing = []domain.ExistingCertificate{old}
	for i := range 5 {
		have := served(fmt.Sprintf("wildcard-u%d-x-com", i), fmt.Sprintf("*.u%d.x.com", i))
		have.Created = now.Add(-time.Hour)
		in.Existing = append(in.Existing, have)
	}
	if got := plan(t, in); len(got.Certificates) != 1 || got.Certificates[0].Name != old.Name {
		t.Errorf("certificates = %+v, want only %s", got.Certificates, old.Name)
	}
	// One that has expired, and of which only the Secret is left, is as good as new.
	expired := served("wildcard-new-a-x-com", "*.new-a.x.com")
	expired.Gone, expired.NotAfter = true, now.Add(-time.Hour)
	in.Existing = append(in.Existing, expired)
	if got := plan(t, in); len(got.Certificates) != 1 || got.Certificates[0].Name != old.Name {
		t.Errorf("certificates = %+v, want only %s", got.Certificates, old.Name)
	}
	// If the owner takes the zone away, it is their decision.
	in.Zones = []string{"y.com"}
	for _, orphan := range plan(t, in).Orphans {
		if !orphan.Removable {
			t.Errorf("%s has to stay, although its zone is gone", orphan.Name)
		}
	}
}

// Key Vault refuses a certificate that is too large, and then the old one there would expire.
func TestBuildPlanLimitsTheLengthOfAllNames(t *testing.T) {
	t.Parallel()
	label := strings.Repeat("a", 60)
	long := func(prefix string, count int) (names []string) {
		for i := range count {
			names = append(names, fmt.Sprintf("*.%s%02d.%s.%s.%s.x.com", prefix, i, label, label, label))
		}
		return names
	}
	total := func(names []string) (sum int) {
		for _, name := range names {
			sum += len(name)
		}
		return sum
	}
	in := domain.PlanInput{Hosts: append(long("n", 98), "app.z.x.com"), Zones: []string{"x.com"}, DiscoveryComplete: true}
	check := func(what string, always ...string) {
		t.Helper()
		got := plan(t, in)
		names := got.Certificates[0].AllNames()
		if sum := total(names); sum > max(10_000, total(always)+len("*.z.x.com")) || sum < 9_500 {
			t.Errorf("%s: %d names have %d characters", what, len(names), sum)
		}
		for _, name := range append(always, "*.z.x.com") {
			if !slices.Contains(names, name) {
				t.Errorf("%s: %s is missing", what, name)
			}
		}
		if got.SkipCounts[domain.ReasonMaxDNSNames] != 99-len(names)+len(always) {
			t.Errorf("%s: %d names are skipped, and %d are on it", what, got.SkipCounts[domain.ReasonMaxDNSNames], len(names))
		}
	}
	check("a new certificate")
	// An older version has asked for all of them. cert-manager has got it, Key Vault not.
	have := served("wildcard-x-com", "*.x.com")
	have.DNSNames = append(long("n", 98), "*.x.com")
	have.InSecret = have.DNSNames
	in.Existing = []domain.ExistingCertificate{have}
	check("one that Key Vault refuses", "*.x.com")
	// If no name fits, there is an empty list, because the API server refuses a status without one.
	have = served("wildcard-x-com", long("k", 52)...)
	full := domain.PlanInput{Hosts: []string{"app.new.x.com"}, Zones: in.Zones, DiscoveryComplete: true, Existing: []domain.ExistingCertificate{have}}
	if got := plan(t, full).Certificates[0]; got.DNSNames == nil || len(got.DNSNames) != 0 || len(got.KeptNames) != 52 {
		t.Errorf("it asks for %#v and keeps %d names", got.DNSNames, len(got.KeptNames))
	}
	// Key Vault has taken these, so they stay.
	have = served("wildcard-x-com", long("o", 30)...)
	in.Existing = []domain.ExistingCertificate{have}
	check("one with long names in use", long("o", 30)...)

	in.Existing, in.Grouping = nil, domain.GroupingPerWildcard
	if got := plan(t, in); len(got.Certificates) != 99 {
		t.Errorf("%d certificates, want one for each of the 99 names", len(got.Certificates))
	}
}

// What the zones no longer allow must not be issued again, whatever the CA is doing.
func TestBuildPlanHoldsNothingOutsideTheZones(t *testing.T) {
	t.Parallel()
	have := served("wildcard-x-com", "*.x.com", "*.y.com")
	have.IssuingSince = now.Add(-10 * time.Minute)
	got := plan(t, domain.PlanInput{
		Hosts: []string{"app.x.com"}, Zones: []string{"x.com"}, DiscoveryComplete: true, Existing: []domain.ExistingCertificate{have},
	})
	if names := got.Certificates[0].AllNames(); !slices.Equal(names, []string{"*.x.com"}) {
		t.Errorf("it asks for %v, want only the name inside the zone", names)
	}
}

// A name that was never issued is the likely reason for a failure. One that another
// certificate covers now has to go only if that is not it.
func TestBuildPlanLeavesOutANewNameBeforeAKeptOne(t *testing.T) {
	t.Parallel()
	all, inUse, planned := []string{"*.b.x.com", "*.new.x.com", "*.x.com"}, []string{"*.b.x.com", "*.x.com"}, []string{"*.x.com"}
	for _, tc := range []struct {
		daysLeft int
		asksFor  []string
		tries    time.Duration // How long an issuance has been running.
		ready    time.Duration // How long it has asked only for names that it has.
		behind   bool
		want     []string
	}{
		{16, all, 0, 0, false, all},
		{14, all, 0, 0, false, inUse},
		{8, inUse, 0, 0, false, inUse},
		{7, inUse, 0, 0, false, planned},
		// An operator that knows this rule may take over so late. Then nobody has tried it
		// without the new name yet.
		{7, all, 0, 0, false, inUse},
		{7, inUse, 0, 0, true, inUse},
		{7, inUse, 0, time.Second, false, inUse},
		{7, all, time.Minute, 0, false, inUse},
		{7, inUse, time.Minute, 0, false, inUse},
		{7, inUse, 2 * time.Hour, 0, false, planned},
		// If the CA never answers, the try without the new name is part of the same issuance.
		{7, all, 2 * time.Hour, 0, false, inUse},
		{7, inUse, 2 * time.Hour, 0, true, inUse},
		{7, inUse, 2 * time.Hour, time.Minute, false, inUse},
		{7, inUse, 4 * time.Hour, 2 * time.Hour, false, planned},
		// What was given up does not come back in the middle of the next try.
		{7, planned, time.Minute, 0, false, planned},
	} {
		have := served("wildcard-x-com", inUse...)
		have.DNSNames, have.RenewalFailed, have.Behind = tc.asksFor, true, tc.behind
		have.RenewalTime, have.NotAfter = now.AddDate(0, 0, tc.daysLeft-30), now.AddDate(0, 0, tc.daysLeft)
		if tc.tries > 0 {
			have.IssuingSince = now.Add(-tc.tries)
		}
		if tc.ready > 0 {
			have.ReadySince = now.Add(-tc.ready)
		}
		got := plan(t, domain.PlanInput{
			Hosts: []string{"app.x.com", "app.b.x.com", "app.new.x.com"}, Zones: []string{"x.com", "b.x.com"},
			Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
		}).Certificates[1]
		if names := got.AllNames(); got.Name != have.Name || !slices.Equal(names, tc.want) {
			t.Errorf("%+v: %s asks for %v", tc, got.Name, names)
		}
	}
}

// "shop.x.com" is a zone of its own now, so "*.x.com" is only kept. If that is all that the
// listener uses, the certificate still has to be renewed for it.
func TestBuildPlanRenewsACertificateOfWhichOnlyKeptNamesAreInUse(t *testing.T) {
	t.Parallel()
	const kept, planned = "*.x.com", "*.new.x.com"
	for _, tc := range []struct {
		daysLeft      int
		asksFor, want []string
	}{
		{16, []string{planned, kept}, []string{planned, kept}},
		{14, []string{planned, kept}, []string{kept}},
		{7, []string{planned, kept}, []string{kept}},
		{7, []string{kept}, []string{planned}},
		{7, []string{planned}, []string{planned}}, // It does not go back and forth.
	} {
		have := served("wildcard-x-com", kept)
		have.DNSNames, have.RenewalFailed = tc.asksFor, true
		have.RenewalTime, have.NotAfter = now.AddDate(0, 0, tc.daysLeft-30), now.AddDate(0, 0, tc.daysLeft)
		got := plan(t, domain.PlanInput{
			Hosts: []string{"shop.x.com", "app.new.x.com"}, Zones: []string{"x.com", "shop.x.com"},
			Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
		})
		cert := got.Certificates[1]
		if names := cert.AllNames(); cert.Name != have.Name || !slices.Equal(names, tc.want) {
			t.Errorf("%+v: %s asks for %v", tc, cert.Name, names)
		}
		if waits := len(got.Skipped) == 1; waits == slices.Contains(tc.want, planned) || cert.DNSNames == nil {
			t.Errorf("%+v: %v are planned and %v skipped", tc, cert.DNSNames, got.Skipped)
		}
	}
}

// "shop.x.com" was the zone, and "x.com" is now. So the hostname needs "*.x.com", which the CA
// refuses. While that waits for the renewal, the listener needs the old name. Status has to
// list it, because Terraform makes the listeners from that.
func TestBuildPlanListsTheOldNameWhileTheNewOneWaits(t *testing.T) {
	t.Parallel()
	for daysLeft, want := range map[int][]string{16: {"*.x.com"}, 14: {"shop.x.com"}, 7: {"*.x.com"}} {
		have := covering("zone:x.com", served("shop-x-com", "shop.x.com"))
		have.DNSNames, have.RenewalFailed, have.IssuingSince = []string{"*.x.com"}, true, now.Add(-time.Minute)
		have.RenewalTime, have.NotAfter = now.AddDate(0, 0, daysLeft-30), now.AddDate(0, 0, daysLeft)
		got := plan(t, domain.PlanInput{
			Hosts: []string{"shop.x.com"}, Zones: []string{"x.com"},
			Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
		})
		cert := got.Certificates[0]
		if cert.Name != have.Name || !slices.Equal(cert.DNSNames, want) || !slices.Equal(cert.AllNames(), want) {
			t.Errorf("%d days before it expires, %s lists %v and asks for %v, want %v", daysLeft, cert.Name, cert.DNSNames, cert.AllNames(), want)
		}
		if waits := len(got.Skipped) == 1; waits != (daysLeft == 14) {
			t.Errorf("%d days before it expires, %v is skipped", daysLeft, got.Skipped)
		}
	}
}

// The same with a certificate that already has 100 names. The one that a kept wildcard is good
// for needs no place on it, so it must not push out the old name.
func TestBuildPlanHasAPlaceForTheOldNameWhileTheNewOneWaits(t *testing.T) {
	t.Parallel()
	const old = "b.a.shop.x.com"
	hosts, others := []string{"www.shop.x.com", "a.shop.x.com", old}, []string{"*.shop.x.com"}
	for i := range domain.MaxDNSNamesPerCertificate - 2 {
		hosts = append(hosts, fmt.Sprintf("app.z%d.a.shop.x.com", i))
		others = append(others, fmt.Sprintf("*.z%d.a.shop.x.com", i))
	}
	have := covering("zone:a.shop.x.com", served("b-a-shop-x-com", append([]string{old}, others...)...))
	have.DNSNames = append([]string{"*.a.shop.x.com"}, others...)
	runsOut(&have)
	got := plan(t, domain.PlanInput{
		Hosts: hosts, Zones: []string{"shop.x.com", "a.shop.x.com"},
		Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
	}).Certificates[0]
	if names := got.AllNames(); got.Name != have.Name || !slices.Contains(names, old) || len(names) != domain.MaxDNSNamesPerCertificate {
		t.Errorf("%s asks for %d names, with %s: %v", got.Name, len(names), old, slices.Contains(names, old))
	}
}

// "a.x.com" is in use, but the certificate asks for "*.x.com" in its place already. It must not
// take the last place from "x.com", whose route may be gone only for a moment.
func TestBuildPlanHasNoPlaceForANameThatItsWildcardReplaces(t *testing.T) {
	t.Parallel()
	others := wildcards(domain.MaxDNSNamesPerCertificate-2, "x.com")
	have := covering("zone:x.com", served("a-x-com", append(slices.Clone(others), "a.x.com", "x.com")...))
	have.DNSNames = append([]string{"*.x.com", "x.com"}, others...)
	for _, zones := range [][]string{{"x.com"}, {"x.com", "a.x.com"}} {
		got := plan(t, domain.PlanInput{
			Hosts: append([]string{"a.x.com", "www.x.com", "app.new.x.com"}, others...), Zones: zones,
			Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
		}).Certificates[0]
		if names := got.AllNames(); got.Name != have.Name || len(names) != len(have.DNSNames) || !slices.Contains(names, "x.com") {
			t.Errorf("zones %v: %s asks for %d names, want %d with x.com: %v", zones, got.Name, len(names), len(have.DNSNames), names)
		}
	}
}

// The same after the certificate with the wildcard was issued, but before Key Vault has it. The route
// of "x.com" is gone for a moment, and that one still needs its place.
func TestBuildPlanHasNoPlaceForANameThatItsWildcardHasReplaced(t *testing.T) {
	t.Parallel()
	others := wildcards(domain.MaxDNSNamesPerCertificate-2, "x.com")
	have := covering("zone:x.com", served("a-x-com", append(slices.Clone(others), "a.x.com", "x.com")...))
	have.DNSNames = append(slices.Clone(others), "*.x.com", "x.com")
	have.InSecret = have.DNSNames
	got := plan(t, domain.PlanInput{
		Hosts: append([]string{"www.x.com", "app.new.x.com"}, others...), Zones: []string{"x.com"},
		Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
	}).Certificates[0]
	slices.Sort(have.DNSNames)
	if names := got.AllNames(); !slices.Equal(names, have.DNSNames) {
		t.Errorf("it asks for %v, want what it has", names)
	}
}

// While an issuance keeps failing, a name leaves as soon as nothing routes it. The listener
// still gets the certificate that has it, so it comes back with its route.
func TestBuildPlanTakesBackANameWithItsRoute(t *testing.T) {
	t.Parallel()
	back := []string{"*.b.x.com"}
	for _, tc := range []struct {
		name           string
		inSecret, want []string
	}{
		{"nothing was issued since then", []string{"*.b.x.com", "*.x.com"}, back},
		{"the Secret was deleted", nil, back},
		{"it was renewed without the name", []string{"*.x.com"}, nil}, // Key Vault gets it in a moment.
	} {
		have := served("wildcard-x-com", "*.b.x.com", "*.x.com")
		have.DNSNames, have.InSecret = []string{"*.x.com"}, tc.inSecret
		got := plan(t, domain.PlanInput{
			Hosts: []string{"app.x.com", "app.b.x.com"}, Zones: []string{"x.com", "b.x.com"},
			Existing: []domain.ExistingCertificate{have}, DiscoveryComplete: true,
		}).Certificates[1]
		if got.Name != have.Name || !slices.Equal(got.KeptNames, tc.want) {
			t.Errorf("%s: %s keeps %v, want %v", tc.name, got.Name, got.KeptNames, tc.want)
		}
	}
}

// The zones are what the policy may ask a CA for, so a name outside them goes
// at once.
func TestBuildPlanKeepsNothingOutsideTheZones(t *testing.T) {
	t.Parallel()
	got := plan(t, domain.PlanInput{
		Hosts: []string{"app.b.x.com"}, Zones: []string{"b.x.com"}, DiscoveryComplete: true,
		Existing: []domain.ExistingCertificate{served("wildcard-b-x-com", "*.b.x.com", "*.x.com")},
	})
	if names := got.Certificates[0].AllNames(); !slices.Equal(names, []string{"*.b.x.com"}) {
		t.Errorf("names = %v, want only *.b.x.com", names)
	}
}

func TestBuildPlanKeepsNoMoreThanFits(t *testing.T) {
	t.Parallel()
	var hosts, names []string
	for i := range domain.MaxDNSNamesPerCertificate - 1 {
		hosts = append(hosts, fmt.Sprintf("app.n%03d.x.com", i))
		names = append(names, fmt.Sprintf("*.n%03d.x.com", i))
	}
	// Both names are not planned for this certificate, and only one fits. The
	// one that sorts last is routed, so that is the one to keep.
	have := served("wildcard-n000-x-com", append(names, "*.a-gone.x.com", "*.z.x.com")...)

	got := plan(t, domain.PlanInput{
		Hosts: append(hosts, "app.z.x.com"), Zones: []string{"x.com", "z.x.com"}, DiscoveryComplete: true,
		Existing: []domain.ExistingCertificate{have},
	}).Certificates[0]
	if !slices.Equal(got.KeptNames, []string{"*.z.x.com"}) || len(got.AllNames()) != domain.MaxDNSNamesPerCertificate {
		t.Errorf("keeps %v and carries %d names, want *.z.x.com and %d",
			got.KeptNames, len(got.AllNames()), domain.MaxDNSNamesPerCertificate)
	}
}

// wildcards returns that many names of the form "*.n000.x.com".
func wildcards(count int, zone string) []string {
	var names []string
	for i := range count {
		names = append(names, fmt.Sprintf("*.n%03d.%s", i, zone))
	}
	return names
}

// A listener may use every name on a certificate that has 100 of them. So a new one has
// to wait until there is a place for it, which can be at the next renewal.
func TestBuildPlanKeepsWhatIsOnTheNewestCertificateFirst(t *testing.T) {
	t.Parallel()
	others := wildcards(domain.MaxDNSNamesPerCertificate-1, "x.com")
	// Key Vault could not be reached, so it still has an older one. Since then, the route of
	// "a.shop.x.com" was gone for a while, and just now that of one of the others.
	behind := covering("zone:x.com", required(served("wildcard-x-com", "a.shop.x.com", "own.x.com")))
	behind.InSecret = append([]string{"own.x.com"}, others...)
	behind.DNSNames = append([]string{"*.shop.x.com", "own.x.com"}, others[1:]...)
	tests := []struct {
		name  string
		hosts []string // Besides the 99.
		last  string   // The one that gets the last place.
	}{
		{"both have a route", []string{"a.shop.x.com", "own.x.com"}, "own.x.com"},
		{"only the other one has a route", []string{"a.shop.x.com"}, "*.shop.x.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := plan(t, domain.PlanInput{
				Hosts: append(tc.hosts, others...), Zones: []string{"x.com", "own.x.com"}, DiscoveryComplete: true,
				Existing: []domain.ExistingCertificate{behind, covering("zone:own.x.com", required(served("own-x-com", "own.x.com")))},
			})
			i := slices.IndexFunc(got.Certificates, func(cert domain.CertificateRequest) bool { return cert.Name == behind.Name })
			names := slices.DeleteFunc(got.Certificates[i].AllNames(), func(name string) bool { return slices.Contains(others, name) })
			if !slices.Equal(names, []string{tc.last}) {
				t.Errorf("besides the others it asks for %v, want %s", names, tc.last)
			}
		})
	}
}

func TestBuildPlanLetsANewNameWaitForAPlace(t *testing.T) {
	t.Parallel()
	names := wildcards(domain.MaxDNSNamesPerCertificate-1, "x.com")
	full := append(slices.Clone(names), "*.old.x.com")
	good := covering("zone:x.com", required(served("wildcard-x-com", full...)))
	renewing, expired := good, left("wildcard-x-com", full...)
	renewing.RenewalTime, expired.NotAfter = now, now.AddDate(0, 0, -1)
	replacing := good
	replacing.DNSNames, replacing.Failed = append(slices.Clone(names), "*.new.x.com"), true
	replacingTwo := replacing
	replacingTwo.DNSNames = append(slices.Clone(names[1:]), "*.new.x.com", "*.x.com")
	replaced := good
	replaced.DNSNames, replaced.InSecret = replacing.DNSNames, replacing.DNSNames
	waits := func(name string) []domain.SkippedHost {
		return []domain.SkippedHost{{Host: name, Reason: domain.ReasonMaxDNSNames}}
	}
	oneZone, twoZones := []string{"x.com"}, []string{"x.com", "old.x.com"}
	tests := []struct {
		name     string
		existing []domain.ExistingCertificate
		zones    []string
		hosts    []string // Besides the 99.
		last     string   // The name in the last place.
		skipped  []domain.SkippedHost
	}{
		{"a route is gone for a moment", []domain.ExistingCertificate{good}, oneZone,
			[]string{"*.new.x.com"}, "*.old.x.com", waits("*.new.x.com")},
		{"a route is gone at the renewal", []domain.ExistingCertificate{renewing}, oneZone,
			[]string{"*.new.x.com"}, "*.new.x.com", nil},
		{"one gets its own zone", []domain.ExistingCertificate{good}, twoZones,
			[]string{"*.old.x.com", "*.new.x.com"}, "*.old.x.com", waits("*.new.x.com")},
		{"one is on another certificate at the renewal, but a listener may still use this one",
			[]domain.ExistingCertificate{renewing, served("wildcard-old-x-com", "*.old.x.com")}, twoZones,
			[]string{"*.old.x.com", "*.new.x.com"}, "*.old.x.com", waits("*.new.x.com")},
		{"the zone's own wildcard is new", []domain.ExistingCertificate{good}, oneZone,
			[]string{"*.old.x.com", "*.x.com"}, "*.old.x.com", waits("*.x.com")},
		{"a route is back, and the new one has the place", []domain.ExistingCertificate{replacing}, oneZone,
			[]string{"*.old.x.com", "*.new.x.com"}, "*.old.x.com", waits("*.new.x.com")},
		{"the same with a zone of its own", []domain.ExistingCertificate{replacing}, twoZones,
			[]string{"*.old.x.com", "*.new.x.com"}, "*.old.x.com", waits("*.new.x.com")},
		{"the zone's own wildcard is new, while another new one is being ordered", []domain.ExistingCertificate{replacing}, oneZone,
			[]string{"*.new.x.com", "*.x.com"}, "*.new.x.com", waits("*.x.com")},
		{"a route is back, and two new ones have the places", []domain.ExistingCertificate{replacingTwo}, oneZone,
			[]string{"*.new.x.com", "*.x.com"}, "*.x.com", waits("*.new.x.com")},
		{"one is on another certificate, while a new one is being ordered",
			[]domain.ExistingCertificate{replacing, covering("zone:a.x.com", required(served("wildcard-a-x-com", "*.a.x.com")))}, oneZone,
			[]string{"*.new.x.com", "*.a.x.com"}, "*.new.x.com", waits("*.a.x.com")},
		{"a route is back, but Key Vault gets the new one in a moment", []domain.ExistingCertificate{replaced}, oneZone,
			[]string{"*.old.x.com", "*.new.x.com"}, "*.new.x.com", waits("*.old.x.com")},
		{"it was pruned", []domain.ExistingCertificate{left("wildcard-x-com", full...)}, oneZone,
			[]string{"*.new.x.com"}, "*.old.x.com", waits("*.new.x.com")},
		{"it was pruned and has expired", []domain.ExistingCertificate{expired}, oneZone,
			[]string{"*.new.x.com"}, "*.new.x.com", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := plan(t, domain.PlanInput{
				Zones: tc.zones, Hosts: append(slices.Clone(names), tc.hosts...), DiscoveryComplete: true,
				Existing: tc.existing,
			})
			i := slices.IndexFunc(got.Certificates, func(cert domain.CertificateRequest) bool { return cert.Name == good.Name })
			if all := got.Certificates[i].AllNames(); !slices.Equal(all, append(slices.Clone(names), tc.last)) {
				t.Errorf("the certificate has %d names, and the last one is %s, want %s", len(all), all[len(all)-1], tc.last)
			}
			if !slices.Equal(got.Skipped, tc.skipped) {
				t.Errorf("skipped = %v, want %v", got.Skipped, tc.skipped)
			}
		})
	}
}

// Without the inner zone its names belong to the outer one. They get the places that are
// free there, those in use first, and take none from a name that is on the certificate.
func TestBuildPlanTakesInTheNamesOfAZoneThatIsGone(t *testing.T) {
	t.Parallel()
	outer, inner := wildcards(95, "x.com"), wildcards(20, "a.x.com")
	got := plan(t, domain.PlanInput{
		Zones: []string{"x.com"}, Hosts: append(slices.Clone(outer), inner...), DiscoveryComplete: true,
		Existing: []domain.ExistingCertificate{
			covering("zone:x.com", required(served("wildcard-x-com", outer...))),
			covering("zone:a.x.com", required(served("wildcard-a-x-com", inner[10:]...))),
			left("wildcard-old-x-com", inner...), // Nobody has needed it lately.
		},
	})
	want := append(slices.Clone(outer), inner[10:15]...)
	slices.Sort(want)
	if len(got.Certificates) != 1 || !slices.Equal(got.Certificates[0].DNSNames, want) {
		t.Errorf("certificates = %+v, want one with %v", got.Certificates, want)
	}
	if len(got.Skipped) != 15 {
		t.Errorf("skipped = %v, want the 15 that did not fit", got.Skipped)
	}
}

// Deleting an orphan ends the renewal of what a listener may be serving. That is
// only right once the certificate that replaces it is there.
func TestBuildPlanJudgesEachOrphan(t *testing.T) {
	t.Parallel()
	notIssued := served("wildcard-x-com", "*.x.com", "x.com")
	notIssued.Issued = nil
	inSecret := notIssued
	inSecret.InSecret = notIssued.DNSNames
	asksForMore, hasMore := served("wildcard-a-x-com", "*.a.x.com"), served("wildcard-a-x-com", "*.a.x.com")
	asksForMore.DNSNames = []string{"*.a.x.com", "*.b.x.com"}
	hasMore.Issued = []string{"*.a.x.com", "*.b.x.com"}
	hasWildcard := served("wildcard-shop-x-com", "*.shop.x.com", "*.x.com")
	hasWildcard.Covers = "zone:shop.x.com"
	refused := served("wildcard-pr--42-x-com", "*.pr--42.x.com")
	refused.Issued = nil

	tests := []struct {
		name string
		in   domain.PlanInput
		want []domain.Orphan
	}{
		{"nothing routes its names", domain.PlanInput{
			Hosts: []string{"app.x.com"}, Zones: []string{"x.com", "y.com"},
			Existing: []domain.ExistingCertificate{served("wildcard-x-com", "*.x.com"), served("wildcard-y-com", "*.y.com")},
		}, []domain.Orphan{{Name: "wildcard-y-com", Removable: true}}},
		{"its zone is gone", domain.PlanInput{
			Hosts: []string{"app.x.com"}, Zones: []string{"x.com"},
			Existing: []domain.ExistingCertificate{served("wildcard-x-com", "*.x.com"), served("wildcard-y-com", "*.y.com")},
		}, []domain.Orphan{{Name: "wildcard-y-com", Removable: true, ZoneGone: true}}},
		{"its replacement does not exist yet", domain.PlanInput{
			Hosts: []string{"app.a.x.com"}, Zones: []string{"a.x.com"},
			Existing: []domain.ExistingCertificate{served("wildcard-x-com", "*.a.x.com", "*.x.com")},
		}, []domain.Orphan{{Name: "wildcard-x-com"}}},
		{"its replacement has another name for the hostname, and does not exist yet", domain.PlanInput{
			Hosts: []string{"shop.x.com"}, Zones: []string{"x.com", "shop.x.com"},
			Existing: []domain.ExistingCertificate{served("wildcard-x-com", "*.x.com")},
		}, []domain.Orphan{{Name: "wildcard-x-com"}}},
		{"its replacement has another name for the hostname, and is in Key Vault", domain.PlanInput{
			Hosts: []string{"shop.x.com"}, Zones: []string{"x.com", "shop.x.com"},
			Existing: []domain.ExistingCertificate{served("shop-x-com", "shop.x.com"), served("wildcard-x-com", "*.x.com")},
		}, []domain.Orphan{{Name: "wildcard-x-com", Removable: true}}},
		{"two certificates replace it, and one does not exist yet", domain.PlanInput{
			Hosts: []string{"app.x.com", "shop.x.com"}, Zones: []string{"x.com", "app.x.com", "shop.x.com"},
			Existing: []domain.ExistingCertificate{served("shop-x-com", "shop.x.com"), served("wildcard-x-com", "*.x.com")},
		}, []domain.Orphan{{Name: "wildcard-x-com"}}},
		{"no CA issues its replacement", domain.PlanInput{
			Hosts: []string{"pr--42.x.com"}, Zones: []string{"x.com", "pr--42.x.com"},
			Existing: []domain.ExistingCertificate{served("wildcard-x-com", "*.x.com")},
		}, []domain.Orphan{{Name: "wildcard-x-com"}}},
		{"no CA has ever issued it", domain.PlanInput{
			Hosts: []string{"app.pr--42.x.com"}, Zones: []string{"x.com"},
			Existing: []domain.ExistingCertificate{refused},
		}, []domain.Orphan{{Name: "wildcard-pr--42-x-com", Removable: true}}},
		{"its replacement is not in Key Vault yet", domain.PlanInput{
			Hosts: []string{"app.x.com", "x.com"}, Zones: []string{"x.com"},
			Existing: []domain.ExistingCertificate{served("x-com", "x.com"), required(notIssued)},
		}, []domain.Orphan{{Name: "x-com"}}},
		{"its replacement is only in the Secret yet", domain.PlanInput{
			Hosts: []string{"app.x.com", "x.com"}, Zones: []string{"x.com"},
			Existing: []domain.ExistingCertificate{served("x-com", "x.com"), inSecret},
		}, []domain.Orphan{{Name: "x-com"}}},
		{"it is gone already", domain.PlanInput{
			Hosts: []string{"app.x.com"}, Zones: []string{"x.com", "y.com"},
			Existing: []domain.ExistingCertificate{served("wildcard-x-com", "*.x.com"), left("wildcard-y-com", "*.y.com")},
		}, nil},
		{"nothing replaces a name that it asks for", domain.PlanInput{
			Hosts: []string{"app.x.com", "app.b.x.com"}, Zones: []string{"x.com"},
			Existing: []domain.ExistingCertificate{asksForMore, served("wildcard-x-com", "*.x.com")},
		}, []domain.Orphan{{Name: "wildcard-a-x-com"}}},
		{"nothing replaces a name that it still has", domain.PlanInput{
			Hosts: []string{"app.x.com", "app.b.x.com"}, Zones: []string{"x.com"},
			Existing: []domain.ExistingCertificate{hasMore, served("wildcard-x-com", "*.x.com")},
		}, []domain.Orphan{{Name: "wildcard-a-x-com"}}},
		{"its replacement is in Key Vault", domain.PlanInput{
			Hosts: []string{"app.x.com", "x.com"}, Zones: []string{"x.com"},
			Existing: []domain.ExistingCertificate{served("x-com", "x.com"), served("wildcard-x-com", "*.x.com", "x.com")},
		}, []domain.Orphan{{Name: "x-com", Removable: true}}},
		{"its replacement has the wildcard for the hostname, and is in Key Vault", domain.PlanInput{
			Hosts: []string{"shop.x.com", "www.shop.x.com"}, Zones: []string{"x.com", "shop.x.com"},
			Existing: []domain.ExistingCertificate{hasWildcard, served("shop-x-com", "shop.x.com")},
		}, []domain.Orphan{{Name: "shop-x-com", Removable: true}}},
		{"only maxCertificates pushed it out", domain.PlanInput{
			Hosts: []string{"app.x.com", "app.y.com"}, Zones: []string{"x.com", "y.com"}, MaxCertificates: 1,
			Existing: []domain.ExistingCertificate{served("wildcard-x-com", "*.x.com"), served("wildcard-y-com", "*.y.com")},
		}, []domain.Orphan{{Name: "wildcard-y-com"}}},
		{"one waits, the other does not", domain.PlanInput{
			Hosts: []string{"app.a.x.com"}, Zones: []string{"a.x.com", "y.com"},
			Existing: []domain.ExistingCertificate{served("wildcard-y-com", "*.y.com"), served("wildcard-x-com", "*.a.x.com", "*.x.com")},
		}, []domain.Orphan{{Name: "wildcard-x-com"}, {Name: "wildcard-y-com", Removable: true}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.in.DiscoveryComplete = true
			if got := plan(t, tc.in).Orphans; !slices.Equal(got, tc.want) {
				t.Errorf("orphans = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// One name that the CA refuses blocks every other name on the same certificate,
// and a hostname comes from whoever can create an Ingress.
func TestBuildPlanSkipsWhatNoPublicCAIssues(t *testing.T) {
	t.Parallel()
	label := strings.Repeat("a", 63)
	long := strings.Repeat("b", 39) + "." + strings.Repeat(label+".", 3)
	tests := []struct {
		name, host string
		required   string // empty when the host has to be skipped
	}{
		{"reserved hyphens in the name", "app.pr--42.x.com", ""},
		{"reserved hyphens in the hostname only", "pr--42.x.com", "*.x.com"},
		{"hyphens elsewhere", "app.preview--42.x.com", "*.preview--42.x.com"},
		{"an international name", "app.xn--mnchen-3ya.x.com", "*.xn--mnchen-3ya.x.com"},
		{"a broken international name", "app.xn--a-\u200b.x.com", ""},
		{"an international name that is not normalized", "app.xn--cafe-yvc.x.com", ""},
		{"ten labels in the name", "h.8.7.6.5.4.3.2.1.x.com", "*.8.7.6.5.4.3.2.1.x.com"},
		{"eleven labels in the name", "h.9.8.7.6.5.4.3.2.1.x.com", ""},
		{"a label of 63 characters", "app." + label + ".x.com", "*." + label + ".x.com"},
		{"a label of 64 characters", "app." + label + "a.x.com", ""},
		// The CA looks up "_acme-challenge." in front of it, and DNS stops at 253 characters.
		{"a name of 237 characters", "app." + long + "x.com", "*." + long + "x.com"},
		{"a name of 238 characters", "app.a" + long + "x.com", ""},
		{"an explicit wildcard", "*.pr--42.x.com", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := plan(t, domain.PlanInput{Hosts: []string{tc.host, "app.other.x.com"}, Zones: []string{"x.com"}})
			names := got.Certificates[0].DNSNames
			if !slices.Contains(names, "*.other.x.com") {
				t.Errorf("names = %v: the other hostname is gone", names)
			}
			if tc.required != "" {
				if !slices.Contains(names, tc.required) || len(got.Skipped) != 0 {
					t.Errorf("names = %v, skipped = %v, want %s planned", names, got.Skipped, tc.required)
				}
				return
			}
			if len(names) != 1 || len(got.Skipped) != 1 || got.Skipped[0].Reason != domain.ReasonNotIssuable ||
				!strings.Contains(got.Skipped[0].Message(), "public CA") {
				t.Errorf("names = %v, skipped = %+v, want the hostname skipped", names, got.Skipped)
			}
		})
	}

	t.Run("unless it has been issued", func(t *testing.T) {
		t.Parallel()
		// A private CA may see it differently, and this one evidently does.
		const name, dnsName = "wildcard-pr--42-x-com", "*.pr--42.x.com"
		for _, have := range []domain.ExistingCertificate{served(name, dnsName), left(name, dnsName)} {
			got := plan(t, domain.PlanInput{
				Hosts: []string{"app.pr--42.x.com"}, Zones: []string{"x.com"}, Existing: []domain.ExistingCertificate{have},
			})
			if names := requestNames(got.Certificates); !slices.Equal(names, []string{name}) {
				t.Errorf("gone %v: certificates = %v, skipped = %+v", have.Gone, names, got.Skipped)
			}
		}
	})
}

// Status shows the first fifty only. Fifty foreign hostnames must not hide the
// one that this policy is expected to cover.
func TestBuildPlanListsSkippedHostsInsideAZoneFirst(t *testing.T) {
	t.Parallel()
	skipped := plan(t, domain.PlanInput{
		Hosts: []string{"a.elsewhere.com", "app.pr--42.x.com", "b.elsewhere.com"}, Zones: []string{"x.com"},
	}).Skipped
	var hosts []string
	for _, host := range skipped {
		hosts = append(hosts, host.Host)
	}
	if want := []string{"app.pr--42.x.com", "a.elsewhere.com", "b.elsewhere.com"}; !slices.Equal(hosts, want) {
		t.Errorf("skipped = %v, want %v", hosts, want)
	}
}

// Whatever routes and policies do, a name in use must not get lost, and a pass
// that changes nothing must ask for nothing new.
func TestBuildPlanNeverLosesANameInUse(t *testing.T) {
	t.Parallel()
	for seed := range uint64(2000) {
		cluster := newRandomCluster(seed)
		certificates := map[string]domain.ExistingCertificate{}
		clock := now
		for pass := range 12 {
			cluster.change()
			hosts := slices.Clone(cluster.hosts)
			if seed%4 == 0 && (cluster.max > 0 || cluster.grouping != domain.GroupingPerWildcard) {
				// More than fit on a certificate, but each time some or all are missing.
				missing := []int{1, 1, 10, 20}[cluster.IntN(4)]
				for _, name := range append(wildcards(90, "x.com"), wildcards(20, "b.x.com")...) {
					if cluster.IntN(20) >= missing {
						hosts = append(hosts, name)
					}
				}
			}
			clock = clock.AddDate(0, 0, cluster.IntN(20))
			in := domain.PlanInput{
				Hosts: hosts, Zones: cluster.zones, MaxCertificates: cluster.max,
				Grouping: cluster.grouping, IssueZoneWildcards: cluster.zoneWildcards,
				Now: clock, DiscoveryComplete: cluster.IntN(4) != 0,
			}
			for _, have := range certificates {
				in.Existing = append(in.Existing, have)
			}
			first := plan(t, in)
			routed := map[string]bool{}
			for _, cert := range first.Certificates {
				for _, name := range cert.DNSNames {
					routed[name] = true
				}
			}
			for _, skipped := range first.Skipped {
				routed[skipped.Host] = true
			}

			for _, cert := range first.Certificates {
				names := cert.AllNames()
				if !slices.IsSorted(names) || len(names) != len(slices.Compact(slices.Clone(names))) || len(names) > domain.MaxDNSNamesPerCertificate {
					t.Fatalf("seed %d, pass %d: %s carries %v", seed, pass, cert.Name, names)
				}
				for _, name := range names {
					if others := slices.DeleteFunc(slices.Clone(names), func(other string) bool { return other == name }); serves(others, name) {
						t.Fatalf("seed %d, pass %d: %s asks for %s next to its wildcard, which Let's Encrypt refuses", seed, pass, cert.Name, name)
					}
				}
				have := certificates[cert.Name]
				soon := !have.RenewalTime.After(clock.Add(time.Hour))
				for _, name := range have.Issued {
					if serves(names, name) || !inZones(name, cluster.zones) {
						continue
					}
					if routed[name] || !in.DiscoveryComplete || !soon {
						t.Fatalf("seed %d, pass %d: %s lost %s, which is in use", seed, pass, cert.Name, name)
					}
				}
			}

			// The CA issues everything, and the certificate is good for sixty days.
			for _, cert := range first.Certificates {
				have := certificates[cert.Name]
				names := cert.AllNames()
				if !slices.Equal(have.Issued, names) || !have.RenewalTime.After(clock) {
					have = domain.ExistingCertificate{Name: cert.Name, DNSNames: names, Issued: names, RenewalTime: clock.AddDate(0, 0, 60)}
				}
				have.Covers = cert.Covers
				certificates[cert.Name] = have
			}
			for name, have := range certificates {
				have.Required = slices.ContainsFunc(first.Certificates, func(cert domain.CertificateRequest) bool { return cert.Name == name })
				certificates[name] = have
			}
			for _, orphan := range first.Orphans {
				if orphan.Removable && cluster.IntN(2) == 0 {
					delete(certificates, orphan.Name)
				}
			}

			in.Existing = nil
			for _, have := range certificates {
				in.Existing = append(in.Existing, have)
			}
			again := plan(t, in)
			for i, cert := range again.Certificates {
				if cert.Name != first.Certificates[i].Name || !slices.Equal(cert.AllNames(), first.Certificates[i].AllNames()) {
					t.Fatalf("seed %d, pass %d: planned again, %+v became %+v", seed, pass, first.Certificates[i], cert)
				}
			}
		}
	}
}

// While the CA does not issue, every pass sees the same, so it has to plan the same. Each
// change of the names is another order.
//
// It can take one more pass if maxCertificates is reached, and one certificate after the other
// gets its place back. None of these stories has that.
func TestBuildPlanSettlesWhileNothingIsIssued(t *testing.T) {
	t.Parallel()
	for seed := range uint64(2000) {
		cluster := newRandomCluster(seed)
		certificates := map[string]domain.ExistingCertificate{}
		for round := range 8 {
			cluster.change()
			for _, name := range slices.Sorted(maps.Keys(certificates)) { // The same story each time.
				have := certificates[name]
				if cluster.IntN(2) == 0 {
					have.Issued, have.InSecret = have.DNSNames, have.DNSNames
				}
				have.RenewalTime = now.Add(time.Duration(cluster.IntN(30)-29) * 24 * time.Hour)
				have.NotAfter = have.RenewalTime.AddDate(0, 0, 30)
				certificates[name] = have
			}
			in := domain.PlanInput{
				Hosts: cluster.hosts, Zones: cluster.zones, MaxCertificates: cluster.max,
				Grouping: cluster.grouping, IssueZoneWildcards: cluster.zoneWildcards,
				Now: now, DiscoveryComplete: cluster.IntN(4) != 0,
			}
			refused := cluster.IntN(3) != 0
			var last []domain.CertificateRequest
			for pass := range 4 {
				in.Existing = nil
				for _, have := range certificates {
					in.Existing = append(in.Existing, have)
				}
				certs := plan(t, in).Certificates
				if pass > 1 && !slices.EqualFunc(certs, last, func(a, b domain.CertificateRequest) bool {
					return a.Name == b.Name && slices.Equal(a.AllNames(), b.AllNames())
				}) {
					t.Fatalf("seed %d, round %d, pass %d: %+v became %+v", seed, round, pass, last, certs)
				}
				last = certs
				for name, have := range certificates {
					have.Required = false
					certificates[name] = have
				}
				for _, cert := range certs {
					have := certificates[cert.Name]
					have.Name, have.Covers, have.DNSNames, have.Required = cert.Name, cert.Covers, cert.AllNames(), true
					isNew := !slices.Equal(have.DNSNames, have.Issued)
					have.Failed, have.RenewalFailed, have.IssuingSince = isNew && refused, refused, time.Time{}
					if !refused {
						have.IssuingSince = now.Add(-2 * time.Hour)
					}
					certificates[cert.Name] = have
				}
			}
		}
	}
}

// serves reports whether a certificate with these names is good for a listener with this one.
func serves(names []string, name string) bool {
	_, parent, _ := strings.Cut(name, ".")
	return slices.Contains(names, name) || !strings.HasPrefix(name, "*.") && slices.Contains(names, "*."+parent)
}

func inZones(name string, zones []string) bool {
	base := strings.TrimPrefix(name, "*.")
	return slices.ContainsFunc(zones, func(zone string) bool {
		return base == zone || strings.HasSuffix(base, "."+zone)
	})
}
