package domain_test

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

func TestBuildPlanDerivesCoveringWildcards(t *testing.T) {
	t.Parallel()
	// A wildcard matches exactly one label: "*.x.com" covers "a.x.com" but
	// neither "x.com" nor "a.b.x.com". The apex needs its own SAN and a deeper
	// host needs a wildcard for its immediate parent.
	tests := []struct {
		name  string
		hosts []string
		zones []string
		want  []domain.CertificateRequest
	}{
		{
			name:  "host yields a parent wildcard",
			hosts: []string{"api.x.com"},
			zones: []string{"x.com"},
			want: []domain.CertificateRequest{
				{Name: "wildcard-x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"*.x.com"}},
			},
		},
		{
			name:  "apex is added as its own SAN",
			hosts: []string{"api.x.com", "x.com"},
			zones: []string{"x.com"},
			want: []domain.CertificateRequest{
				{Name: "wildcard-x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"*.x.com", "x.com"}},
			},
		},
		{
			name:  "deeper host yields a deeper wildcard on the same zone cert",
			hosts: []string{"api.x.com", "a.sub.x.com"},
			zones: []string{"x.com"},
			want: []domain.CertificateRequest{
				{Name: "wildcard-x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"*.sub.x.com", "*.x.com"}},
			},
		},
		{
			name:  "longest zone wins",
			hosts: []string{"a.sub.x.com", "b.x.com"},
			zones: []string{"x.com", "sub.x.com"},
			want: []domain.CertificateRequest{
				{Name: "wildcard-sub-x-com", Zone: "sub.x.com", Covers: "zone:sub.x.com", DNSNames: []string{"*.sub.x.com"}},
				{Name: "wildcard-x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"*.x.com"}},
			},
		},
		{
			name:  "many hosts collapse to one wildcard",
			hosts: []string{"a.x.com", "b.x.com", "c.x.com", "d.x.com"},
			zones: []string{"x.com"},
			want: []domain.CertificateRequest{
				{Name: "wildcard-x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"*.x.com"}},
			},
		},
		{
			name:  "an explicit wildcard host is taken as-is",
			hosts: []string{"*.x.com"},
			zones: []string{"x.com"},
			want: []domain.CertificateRequest{
				{Name: "wildcard-x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"*.x.com"}},
			},
		},
		{
			name:  "case and trailing dots are normalised",
			hosts: []string{"API.X.COM.", "api.x.com"},
			zones: []string{"X.com"},
			want: []domain.CertificateRequest{
				{Name: "wildcard-x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"*.x.com"}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			plan, err := domain.BuildPlan(domain.PlanInput{Hosts: tc.hosts, Zones: tc.zones})
			if err != nil {
				t.Fatalf("BuildPlan: %v", err)
			}
			if !reflect.DeepEqual(plan.Certificates, tc.want) {
				t.Errorf("certificates =\n  %+v\nwant\n  %+v", plan.Certificates, tc.want)
			}
		})
	}
}

func TestBuildPlanRejectsPublicSuffixZones(t *testing.T) {
	t.Parallel()
	// The guard that matters most: a misconfigured zone must never be able to
	// request "*.com" or "*.co.uk".
	for _, zone := range []string{"com", "co.uk", "org", "github.io", "*.x.com"} {
		t.Run(zone, func(t *testing.T) {
			t.Parallel()
			_, err := domain.BuildPlan(domain.PlanInput{
				Hosts: []string{"a." + zone},
				Zones: []string{zone},
			})
			if !errors.Is(err, domain.ErrInvalidZone) {
				t.Errorf("expected ErrInvalidZone for zone %q, got %v", zone, err)
			}
		})
	}
}

func TestBuildPlanRequiresZones(t *testing.T) {
	t.Parallel()
	// Without an allowlist, anyone who can create an Ingress could trigger ACME
	// issuance. An empty zone list is a configuration error, not "allow all".
	_, err := domain.BuildPlan(domain.PlanInput{Hosts: []string{"a.x.com"}})
	if !errors.Is(err, domain.ErrInvalidZone) {
		t.Errorf("expected ErrInvalidZone for an empty allowlist, got %v", err)
	}
}

func TestBuildPlanSkipsRatherThanSilentlyDropping(t *testing.T) {
	t.Parallel()
	plan, err := domain.BuildPlan(domain.PlanInput{
		Hosts: []string{"a.x.com", "a.evil.com", "*.*.x.com", "localhost"},
		Zones: []string{"x.com"},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	want := []domain.SkippedHost{
		{Host: "*.*.x.com", Reason: domain.ReasonMalformed},
		{Host: "a.evil.com", Reason: domain.ReasonOutsideAllowlist},
		{Host: "localhost", Reason: domain.ReasonOutsideAllowlist},
	}
	if !reflect.DeepEqual(plan.Skipped, want) {
		t.Errorf("skipped =\n  %+v\nwant\n  %+v", plan.Skipped, want)
	}
	if len(plan.Certificates) != 1 {
		t.Errorf("certificates = %d, want 1", len(plan.Certificates))
	}
}

func TestBuildPlanEnforcesMaxCertificates(t *testing.T) {
	t.Parallel()
	plan, err := domain.BuildPlan(domain.PlanInput{
		Hosts:           []string{"a.one.com", "a.two.com", "a.three.com"},
		Zones:           []string{"one.com", "two.com", "three.com"},
		MaxCertificates: 2,
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.Certificates) != 2 {
		t.Fatalf("certificates = %d, want 2", len(plan.Certificates))
	}
	// The overflow must be reported, never dropped in silence.
	if len(plan.Skipped) == 0 {
		t.Fatal("overflow was not reported in Skipped")
	}
	for _, skipped := range plan.Skipped {
		if skipped.Reason != domain.ReasonMaxCertificates {
			t.Errorf("reason = %q, want %q", skipped.Reason, domain.ReasonMaxCertificates)
		}
	}
}

func TestBuildPlanPerWildcardGrouping(t *testing.T) {
	t.Parallel()
	plan, err := domain.BuildPlan(domain.PlanInput{
		Hosts:    []string{"a.x.com", "x.com", "a.sub.x.com"},
		Zones:    []string{"x.com"},
		Grouping: domain.GroupingPerWildcard,
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	want := []domain.CertificateRequest{
		{Name: "wildcard-sub-x-com", Zone: "x.com", Covers: "name:sub.x.com", DNSNames: []string{"*.sub.x.com"}},
		{Name: "wildcard-x-com", Zone: "x.com", Covers: "name:x.com", DNSNames: []string{"*.x.com", "x.com"}},
	}
	if !reflect.DeepEqual(plan.Certificates, want) {
		t.Errorf("certificates =\n  %+v\nwant\n  %+v", plan.Certificates, want)
	}
}

func TestBuildPlanIsDeterministic(t *testing.T) {
	t.Parallel()
	// Map iteration must not leak into the output: an unstable plan would churn
	// Certificate resources and mint pointless Key Vault versions.
	input := domain.PlanInput{
		Hosts: []string{"c.x.com", "a.y.com", "b.x.com", "y.com", "a.sub.y.com"},
		Zones: []string{"x.com", "y.com"},
	}
	first, err := domain.BuildPlan(input)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	for i := range 20 {
		next, err := domain.BuildPlan(input)
		if err != nil {
			t.Fatalf("BuildPlan: %v", err)
		}
		if !reflect.DeepEqual(first, next) {
			t.Fatalf("plan differed on iteration %d:\n  %+v\n  %+v", i, first, next)
		}
	}
}

func TestSplitListenerHostnames(t *testing.T) {
	t.Parallel()
	// Application Gateway allows at most five host names per multi-site listener.
	names := []string{"a", "b", "c", "d", "e", "f", "g"}
	got := domain.SplitListenerHostnames(names)

	want := [][]string{{"a", "b", "c", "d", "e"}, {"f", "g"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, group := range got {
		if len(group) > domain.MaxListenerHostnames {
			t.Errorf("group %v exceeds the listener cap of %d", group, domain.MaxListenerHostnames)
		}
	}
}

// Discovery answers "what does the cluster route today". That is empty before
// the first workload exists, yet an Application Gateway listener cannot
// reference a Key Vault certificate that does not exist yet -- so a new zone
// could not be wired up at all without this.
func TestBuildPlanIssuesZoneWildcardsWithoutDiscovery(t *testing.T) {
	t.Parallel()
	plan, err := domain.BuildPlan(domain.PlanInput{
		Zones:              []string{"x.com", "xx.x.com"},
		MaxCertificates:    10,
		Grouping:           domain.GroupingPerZone,
		IssueZoneWildcards: true,
		Hosts:              nil, // nothing routed yet
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	got := map[string][]string{}
	for _, cert := range plan.Certificates {
		got[cert.Name] = cert.DNSNames
	}
	want := map[string][]string{
		"wildcard-x-com":    {"*.x.com"},
		"wildcard-xx-x-com": {"*.xx.x.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("certificates = %v, want %v", got, want)
	}
}

// Seeded names are hostnames like any other, so a discovered host under the
// same zone joins the same certificate rather than producing a second one.
func TestBuildPlanMergesSeededWildcardsWithDiscoveredHosts(t *testing.T) {
	t.Parallel()
	plan, err := domain.BuildPlan(domain.PlanInput{
		Zones:              []string{"x.com"},
		MaxCertificates:    10,
		Grouping:           domain.GroupingPerZone,
		IssueZoneWildcards: true,
		// The apex needs its own SAN: "*.x.com" does not match "x.com".
		Hosts: []string{"api.x.com", "x.com"},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.Certificates) != 1 {
		t.Fatalf("certificates = %d, want 1", len(plan.Certificates))
	}
	want := []string{"*.x.com", "x.com"}
	got := slices.Clone(plan.Certificates[0].DNSNames)
	slices.Sort(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("dnsNames = %v, want %v", got, want)
	}
}

// The seeding must not become a way around the guards: a zone at or above a
// public suffix is still unreachable, and the cap still applies.
func TestBuildPlanSeedingStillHonoursTheGuards(t *testing.T) {
	t.Parallel()
	if _, err := domain.BuildPlan(domain.PlanInput{
		Zones:              []string{"com"},
		MaxCertificates:    10,
		IssueZoneWildcards: true,
	}); err == nil {
		t.Error("a public-suffix zone must be rejected even when seeding")
	}

	// The cap reports the overflow rather than failing the whole plan, so the
	// certificates that do fit are still issued and the rest are visible.
	plan, err := domain.BuildPlan(domain.PlanInput{
		Zones:              []string{"a.com", "b.com", "c.com"},
		MaxCertificates:    2,
		IssueZoneWildcards: true,
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.Certificates) != 2 {
		t.Errorf("certificates = %d, want 2 -- the cap must apply to seeded wildcards", len(plan.Certificates))
	}
	if !slices.ContainsFunc(plan.Skipped, func(s domain.SkippedHost) bool {
		return s.Reason == domain.ReasonMaxCertificates
	}) {
		t.Errorf("skipped = %+v, want the overflow reported with ReasonMaxCertificates", plan.Skipped)
	}
}

func TestBuildPlanNamesAZoneCertificateAfterWhatItCovers(t *testing.T) {
	t.Parallel()
	// The name is what an Application Gateway listener is configured with, so
	// "wildcard-x-com" has to mean a certificate that actually carries
	// "*.x.com". Naming every zone certificate after its zone made it mean
	// "the certificate for zone x.com", which serves nothing on that listener.
	tests := []struct {
		name  string
		hosts []string
		want  domain.CertificateRequest
	}{
		{
			name:  "no zone wildcard is covered",
			hosts: []string{"a.b.x.com"},
			want: domain.CertificateRequest{
				Name: "wildcard-b-x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"*.b.x.com"},
			},
		},
		{
			name:  "only the apex is covered",
			hosts: []string{"x.com"},
			want: domain.CertificateRequest{
				Name: "x-com", Zone: "x.com", Covers: "zone:x.com", DNSNames: []string{"x.com"},
			},
		},
		{
			name:  "the zone wildcard wins when it is covered",
			hosts: []string{"a.x.com", "a.b.x.com", "x.com"},
			want: domain.CertificateRequest{
				Name: "wildcard-x-com", Zone: "x.com", Covers: "zone:x.com",
				DNSNames: []string{"*.b.x.com", "*.x.com", "x.com"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			plan, err := domain.BuildPlan(domain.PlanInput{Hosts: tc.hosts, Zones: []string{"x.com"}})
			if err != nil {
				t.Fatalf("BuildPlan: %v", err)
			}
			want := []domain.CertificateRequest{tc.want}
			if !reflect.DeepEqual(plan.Certificates, want) {
				t.Errorf("certificates =\n  %+v\nwant\n  %+v", plan.Certificates, want)
			}
		})
	}
}

func TestBuildPlanCapNeverEvictsAnIssuedCertificate(t *testing.T) {
	t.Parallel()
	// Reaching the cap must overflow the *new* certificate. Dropping an issued
	// one instead takes it out of the plan, which makes it an orphan that gets no
	// new names any more -- an outage caused by adding an unrelated zone.
	const cap = 2
	issued := planNames(t, domain.PlanInput{
		Zones: []string{"m.com", "z.com"}, MaxCertificates: cap, IssueZoneWildcards: true,
	})
	if want := []string{"wildcard-m-com", "wildcard-z-com"}; !reflect.DeepEqual(issued, want) {
		t.Fatalf("issued = %v, want %v", issued, want)
	}

	// "b.com" sorts before both, so truncating the sorted plan would drop
	// "wildcard-z-com" -- the certificate the cluster is already serving. It may be
	// serving one that was pruned as well.
	for _, last := range []domain.ExistingCertificate{{Name: issued[1]}, left(issued[1], "*.z.com")} {
		plan, err := domain.BuildPlan(domain.PlanInput{
			Zones:              []string{"m.com", "z.com", "b.com"},
			MaxCertificates:    cap,
			IssueZoneWildcards: true,
			Existing:           []domain.ExistingCertificate{{Name: issued[0]}, last},
		})
		if err != nil {
			t.Fatalf("BuildPlan: %v", err)
		}

		got := requestNames(plan.Certificates)
		if !reflect.DeepEqual(got, issued) {
			t.Errorf("certificates = %v, want the already-issued %v", got, issued)
		}
		want := []domain.SkippedHost{{Host: "*.b.com", Reason: domain.ReasonMaxCertificates}}
		if !reflect.DeepEqual(plan.Skipped, want) {
			t.Errorf("skipped = %+v, want %+v", plan.Skipped, want)
		}
	}
}

// While a route is gone for a moment, a certificate that waits can take its place. The one
// in use gets the place back, because no listener uses what was never issued.
func TestBuildPlanGivesAPlaceBackToACertificateInUse(t *testing.T) {
	t.Parallel()
	inUse, planned := served("wildcard-m-com", "*.m.com"), required(served("wildcard-b-com", "*.b.com"))
	waiting := planned
	waiting.Issued = nil
	expired := left("wildcard-m-com", "*.m.com")
	expired.NotAfter = now.AddDate(0, 0, -1)
	tests := []struct {
		name     string
		existing []domain.ExistingCertificate
		want     string
	}{
		{"it was retained", []domain.ExistingCertificate{inUse, waiting}, "wildcard-m-com"},
		{"it was pruned", []domain.ExistingCertificate{left("wildcard-m-com", "*.m.com"), waiting}, "wildcard-m-com"},
		{"it was pruned and has expired", []domain.ExistingCertificate{expired, waiting}, "wildcard-b-com"},
		{"the other one is in Key Vault by now", []domain.ExistingCertificate{inUse, planned}, "wildcard-b-com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := planNames(t, domain.PlanInput{
				Zones: []string{"m.com", "b.com"}, MaxCertificates: 1, IssueZoneWildcards: true, Existing: tc.existing, Now: now,
			})
			if !slices.Equal(got, []string{tc.want}) {
				t.Errorf("certificates = %v, want %s", got, tc.want)
			}
		})
	}
}

// Whoever reads the reason has to raise maxCertificates. The certificate that is full
// is not planned at all.
func TestBuildPlanBlamesTheLimitThatApplies(t *testing.T) {
	t.Parallel()
	got := plan(t, domain.PlanInput{
		Zones: []string{"x.com", "y.com"}, Hosts: []string{"app.new.x.com", "app.y.com"}, MaxCertificates: 1,
		Existing: []domain.ExistingCertificate{
			covering("zone:x.com", served("wildcard-x-com", wildcards(domain.MaxDNSNamesPerCertificate, "x.com")...)),
			covering("zone:y.com", required(served("wildcard-y-com", "*.y.com"))),
		},
	})
	want := []domain.SkippedHost{{Host: "*.new.x.com", Reason: domain.ReasonMaxCertificates}}
	if !slices.Equal(got.Skipped, want) {
		t.Errorf("skipped = %v, want %v", got.Skipped, want)
	}
}

func TestBuildPlanCapStillFillsFromNothing(t *testing.T) {
	t.Parallel()
	// With nothing issued the cap has no existing certificate to protect, so it
	// takes the plan in order. Without this the fix above could pass by never
	// applying the cap at all.
	got := planNames(t, domain.PlanInput{
		Zones: []string{"m.com", "z.com", "b.com"}, MaxCertificates: 2, IssueZoneWildcards: true,
	})
	if want := []string{"wildcard-b-com", "wildcard-m-com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("certificates = %v, want %v", got, want)
	}
}

func planNames(t *testing.T, in domain.PlanInput) []string {
	t.Helper()
	plan, err := domain.BuildPlan(in)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	return requestNames(plan.Certificates)
}

func requestNames(certs []domain.CertificateRequest) []string {
	out := make([]string, 0, len(certs))
	for _, cert := range certs {
		out = append(out, cert.Name)
	}
	return out
}

// Every new subdomain level adds a name to the zone's certificate, and a
// hostname comes from whoever can create an Ingress. Past Let's Encrypt's 100
// names the request is refused and the whole zone stops renewing.
func TestBuildPlanCapsTheNamesOnOneCertificate(t *testing.T) {
	t.Parallel()
	inUse := []string{"*.shop.x.com", "*.zz-last.x.com"}
	hosts := []string{"a.shop.x.com", "a.zz-last.x.com", "x.com", "a.x.com"}
	var flood []string
	for i := range 150 {
		flood = append(flood, fmt.Sprintf("*.flood-%03d.x.com", i))
		hosts = append(hosts, fmt.Sprintf("a.flood-%03d.x.com", i))
	}

	for _, existing := range [][]domain.ExistingCertificate{
		{{Name: "wildcard-x-com", DNSNames: inUse}},
		{left("wildcard-x-com", inUse...)},
		// The others have had certificates as well, but nobody has needed those lately.
		{required(served("wildcard-x-com", inUse...)), served("wildcard-flood-x-com", flood...)},
		{left("wildcard-flood-x-com", append(flood, inUse...)...), served("wildcard-x-com", inUse...)},
	} {
		plan, err := domain.BuildPlan(domain.PlanInput{
			Hosts: hosts, Zones: []string{"x.com"}, MaxCertificates: 10, Existing: existing,
		})
		if err != nil {
			t.Fatalf("BuildPlan: %v", err)
		}
		if len(plan.Certificates) != 1 {
			t.Fatalf("certificates = %d, want 1", len(plan.Certificates))
		}
		names := plan.Certificates[0].DNSNames
		if len(names) != domain.MaxDNSNamesPerCertificate {
			t.Fatalf("names = %d, want %d", len(names), domain.MaxDNSNamesPerCertificate)
		}

		// What is already served keeps its place. "*.zz-last.x.com" sorts after
		// every flood name, so a cap that simply truncated would have dropped it.
		for _, want := range append([]string{"*.x.com", "x.com"}, inUse...) {
			if !slices.Contains(names, want) {
				t.Errorf("%q was dropped from the certificate", want)
			}
		}

		// And the overflow is reported, not silently lost.
		dropped := 0
		for _, skipped := range plan.Skipped {
			if skipped.Reason == domain.ReasonMaxDNSNames {
				dropped++
			}
		}
		if want := 154 - domain.MaxDNSNamesPerCertificate; dropped != want {
			t.Errorf("reported %d names over the cap, want %d", dropped, want)
		}
	}
}

// Whoever can create an Ingress can put very many hostnames into it. The cap leaves them out,
// but every one of them is looked at first, and all other policies wait for that. So it has to
// stay about as cheap as without a certificate.
func TestBuildPlanStaysFastWithVeryManyNames(t *testing.T) {
	hosts := []string{"app.x.com"}
	for i := range 30_000 {
		hosts = append(hosts, fmt.Sprintf("app.a%d.x.com", i))
	}
	alone, with := time.Hour, time.Hour
	for range 3 {
		measure := func(existing ...domain.ExistingCertificate) time.Duration {
			start := time.Now()
			if _, err := domain.BuildPlan(domain.PlanInput{
				Hosts: hosts, Zones: []string{"x.com"}, MaxCertificates: 10, Existing: existing,
				Now: now, DiscoveryComplete: true,
			}); err != nil {
				t.Fatalf("BuildPlan: %v", err)
			}
			return time.Since(start)
		}
		alone = min(alone, measure())
		with = min(with, measure(served("wildcard-x-com", "*.x.com")))
	}
	if with > 4*alone {
		t.Errorf("a plan takes %v with a certificate, but only %v without one", with, alone)
	}
}

// Whoever may create routes decides how many hostnames there are. The planner must not remember
// them all, and still come to the same certificate.
func TestBuildPlanRemembersOnlyWhatItCanUse(t *testing.T) {
	t.Parallel()
	const count = 50_000
	hosts := []string{"www.x.com", "x.com", "www.zz.x.com"}
	for i := range count {
		hosts = append(hosts, fmt.Sprintf("a.n%05d.x.com", i), fmt.Sprintf("n%05d.other.org", i))
	}
	slices.Sort(hosts)
	have := domain.ExistingCertificate{
		Name: "wildcard-x-com", DNSNames: []string{"*.n49998.x.com"}, Issued: []string{"*.n49999.x.com"}, RenewalTime: now.AddDate(0, 0, 30),
	}
	got := plan(t, domain.PlanInput{Hosts: hosts, Zones: []string{"x.com"}, DiscoveryComplete: true, Existing: []domain.ExistingCertificate{have}})

	// The two of the zone, the two that exist, and the first 96 of the others.
	want := []string{"*.n49998.x.com", "*.n49999.x.com", "*.x.com", "x.com"}
	for i := range 96 {
		want = append(want, fmt.Sprintf("*.n%05d.x.com", i))
	}
	slices.Sort(want)
	if len(got.Certificates) != 1 || !slices.Equal(got.Certificates[0].AllNames(), want) {
		t.Errorf("it asks for %v, want %v", got.Certificates, want)
	}
	counts := domain.SkipCounts{domain.ReasonOutsideAllowlist: count, domain.ReasonMaxDNSNames: count + 1 - 2 - 96}
	if !maps.Equal(got.SkipCounts, counts) {
		t.Errorf("it skips %v, want %v", got.SkipCounts, counts)
	}
	if len(got.Skipped) != 1000 || got.Skipped[0].Host != "*.n00096.x.com" || got.Skipped[999].Host != "*.n01095.x.com" {
		t.Errorf("it lists %d, from %v on", len(got.Skipped), got.Skipped[0])
	}
}

func TestUncoveredCountsWhatSomebodyHasToLookAt(t *testing.T) {
	t.Parallel()
	skipped := domain.SkipCounts{
		domain.ReasonOutsideAllowlist: 7, domain.ReasonMalformed: 1, domain.ReasonNotIssuable: 2, domain.ReasonMaxCertificates: 1,
	}
	if got := skipped.Total(); got != 11 {
		t.Errorf("Total() = %d, want 11", got)
	}
	// A metric that is absent looks the same as one that is not there yet, so a
	// reason without a hostname has to be in the result.
	want := domain.SkipCounts{
		domain.ReasonMalformed: 1, domain.ReasonNotIssuable: 2, domain.ReasonMaxCertificates: 1, domain.ReasonMaxDNSNames: 0,
		domain.ReasonNotRenewed: 0, domain.ReasonOrdering: 0, domain.ReasonChangesTooOften: 0,
	}
	if got := skipped.Uncovered(); !maps.Equal(got, want) {
		t.Errorf("Uncovered() = %v, want %v", got, want)
	}
}
