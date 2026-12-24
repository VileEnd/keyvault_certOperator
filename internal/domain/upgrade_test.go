package domain_test

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	v013 "github.com/VileEnd/keyvault_certOperator/internal/domain/testdata/v013"
)

// The first pass after an upgrade must ask for exactly what v0.1.3 asked for. A
// changed name takes the certificate away from the listener that uses it, and a
// changed list of names is issued again. testdata/v013 is that release's planner,
// copied without a change:
//
//	git show v0.1.3:internal/domain/wildcard.go | diff - internal/domain/testdata/v013/wildcard.go
func TestBuildPlanAsksForWhatV013AskedFor(t *testing.T) {
	t.Parallel()
	for seed := range uint64(5000) {
		cluster := newRandomCluster(seed)
		prunes := cluster.IntN(2) == 0
		for pass := range 4 {
			cluster.change()
			before := cluster.runV013(t)
			if prunes {
				cluster.prune(func(string) bool { return true })
			}

			after, err := domain.BuildPlan(cluster.input())
			if err != nil {
				t.Fatalf("seed %d, pass %d: %v", seed, pass, err)
			}
			if diff := planDiff(before, after); diff != "" {
				t.Fatalf("seed %d, pass %d: %s\nhosts: %v\nzones: %v", seed, pass, diff, cluster.hosts, cluster.zones)
			}
		}
	}
}

// randomCluster is a cluster that v0.1.3 looks after, with a CA that issues
// everything at once.
type randomCluster struct {
	*rand.Rand
	hosts, zones    []string
	max             int
	grouping        domain.Grouping
	zoneWildcards   bool
	certificates    map[string][]string  // by name, the DNS names on it
	covers          map[string]string    // by name, unless v0.1.3 made it
	required        map[string]bool      // by name, what the last pass planned
	gone            map[string]bool      // by name, if only the Secret is left
	expires         map[string]time.Time // by name, later than before if it was planned
	possibleHosts   []string
	possibleZones   []string
	certificateTime time.Time
}

func newRandomCluster(seed uint64) *randomCluster {
	c := &randomCluster{
		Rand:         rand.New(rand.NewPCG(seed, 0)),
		certificates: map[string][]string{},
		covers:       map[string]string{},
		gone:         map[string]bool{},
		expires:      map[string]time.Time{},
		// Names that are close to each other on purpose: "foo-x.com" and
		// "foo.x.com" lead to the same Key Vault name.
		possibleZones:   []string{"x.com", "b.x.com", "foo.b.x.com", "foo.x.com", "foo-x.com", "y.com", "a.y.com", "1z.com"},
		possibleHosts:   []string{"elsewhere.com", "*.b.y.com", "y.com", "*.*.x.com"},
		certificateTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	for _, zone := range c.possibleZones {
		for _, prefix := range []string{"", "*.", "app.", "app.a.", "app.b.", "app.pr--42.", "pr--42.", "app.foo."} {
			c.possibleHosts = append(c.possibleHosts, prefix+zone)
		}
	}
	return c
}

// change replaces hosts, and now and then the policy.
func (c *randomCluster) change() {
	c.hosts = c.pick(c.possibleHosts, c.IntN(12))
	if len(c.zones) == 0 || c.IntN(3) == 0 {
		c.zones = c.pick(c.possibleZones, 1+c.IntN(4))
		c.max = c.IntN(6)
		c.zoneWildcards = c.IntN(3) == 0
		c.grouping = []domain.Grouping{"", domain.GroupingPerZone, domain.GroupingPerWildcard}[c.IntN(3)]
	}
}

func (c *randomCluster) pick(from []string, count int) []string {
	var picked []string
	for _, i := range c.Perm(len(from))[:count] {
		picked = append(picked, from[i])
	}
	return picked
}

// runV013 does what one pass of v0.1.3 does under orphanPolicy Retain, twice:
// the second pass knows the certificates that the first one made.
func (c *randomCluster) runV013(t *testing.T) v013.Plan {
	t.Helper()
	var plan v013.Plan
	for range 2 {
		in := v013.PlanInput{
			Hosts: c.hosts, Zones: c.zones, MaxCertificates: c.max,
			Grouping: v013.Grouping(c.grouping), IssueZoneWildcards: c.zoneWildcards,
		}
		for name, dnsNames := range c.certificates {
			if c.gone[name] {
				continue
			}
			in.Existing = append(in.Existing, name)
			in.ExistingDNSNames = append(in.ExistingDNSNames, dnsNames...)
		}
		var err error
		if plan, err = v013.BuildPlan(in); err != nil {
			t.Fatalf("v0.1.3: %v", err)
		}
		c.required = map[string]bool{}
		for _, cert := range plan.Certificates {
			c.issue(cert.Name, "", cert.DNSNames)
		}
	}
	return plan
}

// issue does what a pass has done for a certificate that it planned.
func (c *randomCluster) issue(name, covers string, dnsNames []string) {
	c.certificates[name], c.covers[name], c.required[name], c.gone[name] = dnsNames, covers, true, false
	if c.expires[name].IsZero() {
		c.expires[name] = c.certificateTime
	}
	for _, other := range c.expires {
		if !other.Before(c.expires[name]) {
			c.expires[name] = other.Add(time.Hour)
		}
	}
}

// prune leaves only the Secret of certificates that the last pass did not plan.
func (c *randomCluster) prune(removable func(name string) bool) {
	for name := range c.certificates {
		if !c.required[name] && removable(name) {
			c.gone[name] = true
		}
	}
}

func (c *randomCluster) input() domain.PlanInput {
	in := domain.PlanInput{
		Hosts: c.hosts, Zones: c.zones, MaxCertificates: c.max,
		Grouping: c.grouping, IssueZoneWildcards: c.zoneWildcards,
		Now: c.certificateTime, DiscoveryComplete: len(c.hosts) > 0,
	}
	for _, name := range slices.Sorted(maps.Keys(c.certificates)) { // The same story each time.
		dnsNames := c.certificates[name]
		have := domain.ExistingCertificate{
			Name: name, Covers: c.covers[name], Required: c.required[name],
			DNSNames: dnsNames, Issued: dnsNames, InSecret: dnsNames, RenewalTime: c.certificateTime.AddDate(0, 0, 60),
		}
		if c.gone[name] {
			have = domain.ExistingCertificate{
				Name: name, Covers: c.covers[name], InSecret: dnsNames, Gone: true, NotAfter: c.expires[name],
			}
		}
		in.Existing = append(in.Existing, have)
	}
	return in
}

// apply does what a pass does with its plan under orphanPolicy Retain.
func (c *randomCluster) apply(plan domain.Plan) {
	c.required = map[string]bool{}
	for _, cert := range plan.Certificates {
		c.issue(cert.Name, cert.Covers, cert.AllNames())
	}
}

// allows reports whether the policy may have a certificate with this name.
func (c *randomCluster) allows(dnsName string) bool {
	return slices.ContainsFunc(c.zones, func(zone string) bool {
		return strings.HasSuffix("."+strings.TrimPrefix(dnsName, "*."), "."+zone)
	})
}

func planDiff(before v013.Plan, after domain.Plan) string {
	if len(before.Certificates) != len(after.Certificates) {
		return fmt.Sprintf("certificates = %+v, v0.1.3 planned %+v", after.Certificates, before.Certificates)
	}
	for i, was := range before.Certificates {
		is := after.Certificates[i]
		if is.Name != was.Name || is.Zone != was.Zone || !reflect.DeepEqual(is.AllNames(), was.DNSNames) {
			return fmt.Sprintf("certificate %d = %+v, v0.1.3 planned %+v", i, is, was)
		}
	}
	// v0.1.3 also lists what no public CA issues, but as a certificate that was
	// one too many. This CA has not issued it either.
	if slices.ContainsFunc(after.Skipped, func(s domain.SkippedHost) bool { return s.Reason == domain.ReasonNotIssuable }) {
		return ""
	}
	// The order changed on purpose, so only what is in the list counts.
	var wasSkipped, isSkipped []string
	for _, skipped := range before.Skipped {
		wasSkipped = append(wasSkipped, skipped.Host+": "+skipped.Reason)
	}
	for _, skipped := range after.Skipped {
		isSkipped = append(isSkipped, skipped.Host+": "+skipped.Message())
	}
	slices.Sort(wasSkipped)
	slices.Sort(isSkipped)
	if !slices.Equal(wasSkipped, isSkipped) {
		return fmt.Sprintf("skipped = %v, v0.1.3 skipped %v", isSkipped, wasSkipped)
	}
	return ""
}
