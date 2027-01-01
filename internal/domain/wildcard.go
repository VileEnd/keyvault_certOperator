package domain

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

// Grouping selects how discovered hostnames are packed into certificates.
type Grouping string

const (
	// GroupingPerZone issues one SAN certificate per zone, covering every
	// wildcard discovered under it plus the apex. This is the default: it keeps
	// the certificate count -- and therefore the Application Gateway listener,
	// site and SSL-certificate count -- as low as possible.
	GroupingPerZone Grouping = "PerZone"
	// GroupingPerWildcard issues one certificate per distinct wildcard.
	GroupingPerWildcard Grouping = "PerWildcard"
)

// MaxDNSNamesPerCertificate is the most subject alternative names one
// certificate may carry. It is Let's Encrypt's limit, and a request above it is
// refused outright -- which, for a per-zone certificate, means the whole zone
// stops renewing. Every new subdomain level under a zone adds a name, and a
// hostname comes from whoever can create an Ingress, so without a cap one
// namespace can break the certificate every other one depends on.
const MaxDNSNamesPerCertificate = 100

// maxNamesLength is how many characters all names on the certificate of a zone may have together.
// Key Vault has a limit for the size of a certificate, and some CAs have one for an order. 100
// names of up to 100 characters fit. Without this, the one in Key Vault could expire, because the
// next one is too large for it.
const maxNamesLength = 10_000

// MaxListenerHostnames is Application Gateway's hard cap on host names per
// multi-site HTTPS listener. A certificate may carry more SANs than this; the
// names simply have to be spread across several listeners.
const MaxListenerHostnames = 5

// CertificateRequest is one certificate the cluster needs: a name, the zone it
// belongs to, and the SANs it must cover.
type CertificateRequest struct {
	// Name is the Key Vault certificate name and the cert-manager Certificate name.
	Name string
	// Covers says what the certificate is for: "zone:x.com" or "name:x.com", depending
	// on the grouping. It stays as it is when the DNS names change, so it finds the
	// certificate again.
	Covers string
	// Zone is the allowlisted zone this certificate was planned under.
	Zone string
	// DNSNames are the SANs, sorted, e.g. ["*.x.com", "x.com"].
	DNSNames []string
	// KeptNames are the SANs it carries beyond those, sorted; see keptNames.
	KeptNames []string
	// Implied are those of DNSNames that it does not carry, because one of KeptNames is a
	// wildcard that is good for them.
	Implied []string
}

// AllNames returns every SAN the certificate must carry, sorted.
func (c CertificateRequest) AllNames() []string {
	names := append(append([]string(nil), c.DNSNames...), c.KeptNames...)
	names = slices.DeleteFunc(names, func(name string) bool { return slices.Contains(c.Implied, name) })
	sort.Strings(names)
	return names
}

// leaveOutImplied leaves out a name such as "shop.x.com" if the certificate gets "*.x.com"
// as well. Let's Encrypt refuses to put both on one, and the wildcard is enough. If both
// are in use, the CA has accepted them, and nothing changes.
//
// It returns the wildcards that a kept name leaves for. The listener needs these now.
func (c *CertificateRequest) leaveOutImplied(inUse []string) (needed []string) {
	names := c.AllNames()
	implied := func(name string) bool {
		// Most names are wildcards themselves. Without a look at that first, a zone with very
		// many names would take minutes.
		wildcard := wildcardFor(name)
		return wildcard != "" && slices.Contains(names, wildcard) &&
			(!slices.Contains(inUse, name) || !slices.Contains(inUse, wildcard))
	}
	for _, name := range c.DNSNames {
		if implied(name) {
			c.Implied = append(c.Implied, name)
		}
	}
	var kept []string
	for _, name := range c.KeptNames {
		if implied(name) {
			needed = append(needed, wildcardFor(name))
		} else {
			kept = append(kept, name)
		}
	}
	c.KeptNames = kept
	return needed
}

// SkippedHost records a hostname that was deliberately not covered, and why.
// Nothing is ever dropped silently: every skip is reported in status.
type SkippedHost struct {
	Host   string
	Reason SkipReason
	// Detail says what is wrong with this one, where the reason does not.
	Detail string
}

// SkipReason is a fixed code, so it can label a metric. Message is for people.
type SkipReason string

// The reasons a hostname is not covered.
const (
	ReasonOutsideAllowlist SkipReason = "outside_zones"
	ReasonMalformed        SkipReason = "malformed"
	ReasonNotIssuable      SkipReason = "not_issuable"
	ReasonMaxCertificates  SkipReason = "max_certificates"
	ReasonMaxDNSNames      SkipReason = "max_dns_names"
	ReasonNotRenewed       SkipReason = "not_renewed"
	ReasonOrdering         SkipReason = "ordering"
	ReasonChangesTooOften  SkipReason = "changes_too_often"
)

var skipMessages = map[SkipReason]string{
	ReasonOutsideAllowlist: "hostname is not inside any configured zone",
	ReasonMalformed:        "hostname is malformed or not a usable wildcard",
	ReasonNotIssuable:      "a public CA would refuse the certificate because of this name",
	ReasonMaxCertificates:  "maxCertificates reached; certificate not planned",
	ReasonMaxDNSNames:      "the zone's certificate already carries the maximum of 100 names, or of 10,000 characters; hostname not covered",
	ReasonNotRenewed: "the certificate could not be renewed with this new name and expires soon, " +
		"so it is renewed without the name first",
	ReasonOrdering: "the CA is issuing the zone's certificate right now; this name follows after that, or after an hour",
	ReasonChangesTooOften: "the names of the zone's certificate have changed 10 times within 24 hours, " +
		"and the CA issues only so many certificates for a domain; this name follows later",
}

// SkipCounts says how many hostnames get no certificate, by reason.
type SkipCounts map[SkipReason]int

// Total counts all of them.
func (c SkipCounts) Total() (total int) {
	for _, count := range c {
		total += count
	}
	return total
}

// Uncovered counts only the hostnames inside a zone. Every reason is in the result, also with
// 0. A hostname outside of all zones is none of the policy's business.
func (c SkipCounts) Uncovered() SkipCounts {
	counts := SkipCounts{}
	for reason := range skipMessages {
		if reason != ReasonOutsideAllowlist {
			counts[reason] = c[reason]
		}
	}
	return counts
}

// Message explains the skip in a sentence.
func (s SkippedHost) Message() string {
	if s.Detail == "" {
		return skipMessages[s.Reason]
	}
	return skipMessages[s.Reason] + ": " + s.Detail
}

// PlanInput is the whole input to BuildPlan.
type PlanInput struct {
	// Hosts are the hostnames discovered from Ingress and HTTPRoute resources.
	Hosts []string
	// Zones is the required allowlist of DNS zones we may issue inside.
	Zones []string
	// MaxCertificates caps how many certificates may be planned.
	MaxCertificates int
	// Existing are the certificates this policy generated earlier.
	//
	// A planned certificate continues one of them wherever it can, see
	// nameCertificates, and keeps names that a listener may use, see keptNames.
	// The rest are orphans.
	//
	// At a limit they come first: MaxCertificates turns away a new certificate
	// rather than one that exists, and MaxDNSNamesPerCertificate a new name
	// rather than one the certificate already carries. Otherwise a zone or a
	// hostname that merely sorts early would push out one that is being served.
	Existing []ExistingCertificate
	// Others are the certificates other policies generated in the same place. They only
	// matter for the name of a new certificate.
	Others []ExistingCertificate
	// Now is the time the renewal of an existing certificate is compared with.
	Now time.Time
	// DiscoveryComplete means that Hosts can be believed. When it is false, no
	// certificate loses a name that is in Key Vault.
	DiscoveryComplete bool
	// Grouping selects the packing strategy; empty means GroupingPerZone.
	Grouping Grouping
	// IssueZoneWildcards plans "*.zone" for every configured zone, whether or
	// not anything in the cluster routes a name under it.
	//
	// Discovery alone cannot express "this gateway must always serve *.x.com".
	// It answers "what does the cluster route today", which is empty before the
	// first workload exists -- and Application Gateway needs the certificate in
	// Key Vault *before* a listener can reference it. That ordering makes the
	// discovered-only behaviour a chicken-and-egg problem for a new zone.
	//
	// The seeded names go through exactly the same guards as a discovered one:
	// the zone allowlist, the public-suffix check and the certificate cap.
	IssueZoneWildcards bool
}

// Whoever may create routes decides how many hostnames there are. The planner looks at all of
// them, but these limits keep it from remembering more than it can use.
const (
	maxSkippedHosts = 1000
	// maxNamesPerZone is how many names beyond those of the existing certificates get a chance.
	// The places are MaxDNSNamesPerCertificate, and the first in sort order get them.
	maxNamesPerZone = 1000
)

// Plan is the desired certificate state derived from discovered hostnames.
type Plan struct {
	Certificates []CertificateRequest
	// Skipped are the first maxSkippedHosts hostnames that get no certificate, those inside a
	// zone before the others. SkipCounts counts all. If a zone has thousands of names too many,
	// it can count one of them more than once.
	Skipped    []SkippedHost
	SkipCounts SkipCounts
	// Orphans are the existing certificates that are not in Certificates.
	Orphans []Orphan
}

// BuildPlan turns discovered hostnames into the set of certificates to issue.
//
// Discovery-driven issuance is the most dangerous part of this operator: anyone
// who can create an Ingress could otherwise trigger ACME issuance and burn the
// Let's Encrypt rate limits for a registered domain. Five guards apply, and
// none of them are optional:
//
//  1. Zones is a required allowlist. A hostname outside every configured zone is
//     skipped, never issued.
//  2. Every zone is checked against the Public Suffix List, so "com" or "co.uk"
//     can never become "*.com" or "*.co.uk".
//  3. MaxCertificates caps the plan; the overflow is reported, not issued. New certificates that
//     are not planned any more count for a day, see applyLimit.
//  4. MaxDNSNamesPerCertificate caps the names under one zone, likewise. MaxNameChanges caps
//     how often they change.
//  5. A name that no public CA issues is skipped, because it would block every
//     other name on the same certificate.
//
// Wildcards match exactly one label, so "*.x.com" covers "a.x.com" but neither
// "x.com" nor "a.b.x.com". The apex is therefore added as its own SAN, and a
// deeper hostname yields a wildcard for its immediate parent.
func BuildPlan(in PlanInput) (Plan, error) {
	zones, err := normalizeZones(in.Zones)
	if err != nil {
		return Plan{}, err
	}

	plan := Plan{SkipCounts: SkipCounts{}}
	required := map[string]*zoneNames{}

	existing := make(map[string]ExistingCertificate, len(in.Existing))
	requested, issued, routed := map[string]int{}, map[string]struct{}{}, routedNames{}
	for _, cert := range in.Existing {
		existing[cert.Name] = cert
		for _, name := range cert.names() {
			routed[name] = map[string]struct{}{}
			if best, ok := requested[name]; !ok || standing(cert) < best {
				requested[name] = standing(cert)
			}
		}
		for _, name := range cert.inUse() {
			routed[name] = map[string]struct{}{}
			issued[name] = struct{}{}
		}
	}

	hosts := in.Hosts
	seeded := make([]string, 0, len(zones))
	if in.IssueZoneWildcards {
		// Seeded rather than special-cased downstream: "*.zone" is a hostname
		// like any other, so it picks up the guards, the grouping and the
		// naming without a second code path that could drift from the first.
		for _, zone := range zones {
			seeded = append(seeded, "*."+zone)
		}
	}

	for i := range len(seeded) + len(hosts) {
		var host string
		if i < len(seeded) {
			host = seeded[i]
		} else {
			host = NormalizeHost(hosts[i-len(seeded)])
		}
		if host == "" {
			continue
		}

		zone, ok := longestMatchingZone(host, zones)
		if !ok {
			plan.skip(SkippedHost{Host: host, Reason: ReasonOutsideAllowlist})
			continue
		}

		name, err := requiredName(host, zone)
		if err != nil {
			plan.skip(SkippedHost{Host: host, Reason: ReasonMalformed})
			continue
		}

		// A name that has been issued before is fine, whatever the rules say: the
		// CA may be a private one.
		if _, ok := issued[name]; !ok {
			if problem := whyNotIssuable(name); problem != "" {
				plan.skip(SkippedHost{
					Host: host, Reason: ReasonNotIssuable, Detail: name + " " + problem,
				})
				// A certificate may have another name for the hostname, from before the
				// zones changed. That one has to stay. Nothing waits for the one here.
				routed.add(host, name)
				delete(routed, name)
				continue
			}
		}

		if required[zone] == nil {
			required[zone] = &zoneNames{names: map[string]struct{}{}}
		}
		// routed has the names of all existing certificates, whether in use or only asked for.
		first := routed[name] != nil || name == zone || name == "*."+zone
		for _, name := range required[zone].add(name, first) {
			plan.skip(SkippedHost{Host: name, Reason: ReasonMaxDNSNames})
		}
		routed.add(host, name)
	}

	grouping := in.Grouping
	if grouping == "" {
		grouping = GroupingPerZone
	}
	planned := make(map[string][]string, len(required))
	for zone, all := range required {
		room := places{names: MaxDNSNamesPerCertificate, characters: maxNamesLength}
		if grouping == GroupingPerWildcard {
			room.characters = math.MaxInt // They do not share a certificate.
		}
		planned[zone] = capDNSNames(zone, all.sorted(), room, nil, requested)
	}
	certs, err := group(planned, grouping)
	if err != nil {
		return Plan{}, err
	}
	in.nameCertificates(certs, zones, grouping)

	certs, overflow, unused := in.applyLimit(certs, existing, zones)
	detail := ""
	if unused > 0 {
		detail = fmt.Sprintf("%d that are not planned any more were created within the last 24 hours and still count", unused)
	}
	for _, cert := range overflow {
		for _, name := range cert.DNSNames {
			delete(required[cert.Zone].names, name)
			plan.skip(SkippedHost{Host: name, Reason: ReasonMaxCertificates, Detail: detail})
		}
	}

	for i := range certs {
		cert := &certs[i]
		if have, ok := existing[cert.Name]; ok {
			// Only now is it clear which certificate goes on. What is on it comes first.
			if grouping == GroupingPerZone {
				cert.DNSNames = required[cert.Zone].sorted()
			}
			var waiting []string
			cert.DNSNames, waiting = have.renewable(cert.DNSNames, in.Now)
			cert.KeptNames = in.keptNames(*cert, have, zones, routed, waiting)
			if len(cert.DNSNames)+len(cert.KeptNames) == 0 {
				cert.DNSNames, waiting = waiting, nil // There would be nothing left to renew.
			}
			var later, instead []string
			for _, name := range waiting {
				if GoodFor(cert.KeptNames, name) {
					cert.DNSNames = append(cert.DNSNames, name) // It gets left out below.
					continue
				}
				later = append(later, name)
				delete(required[cert.Zone].names, name)
				plan.skip(SkippedHost{Host: name, Reason: ReasonNotRenewed})
			}
			// The hostname of such a name can have another one here, from before the zones
			// changed. Until then, its listener needs that one, so it is planned instead.
			cert.KeptNames = slices.DeleteFunc(cert.KeptNames, func(name string) bool {
				if !routed.anyOf(name, later) {
					return false
				}
				instead = append(instead, name)
				return true
			})
			cert.DNSNames = append(cert.DNSNames, instead...)
			slices.Sort(cert.DNSNames)
			// After what the listeners need comes what is being ordered, because for another new name
			// the order would start again.
			first := [][]string{have.latest(), cert.leaveOutImplied(have.inUse()), have.names()}
			room := places{
				names:      MaxDNSNamesPerCertificate - len(cert.KeptNames),
				characters: maxNamesLength - length(cert.KeptNames),
				always:     have.inUse(),
			}
			cert.DNSNames = capDNSNames(cert.Zone, cert.DNSNames, room, first, requested)
			waiting, why := in.hold(cert, have, zones)
			for _, name := range waiting {
				delete(required[cert.Zone].names, name)
				plan.skip(SkippedHost{Host: name, Reason: why})
			}
		}
		for _, name := range cert.DNSNames {
			delete(required[cert.Zone].names, name)
		}
	}
	for _, left := range required {
		for name := range left.names {
			plan.skip(SkippedHost{Host: name, Reason: ReasonMaxDNSNames})
		}
	}

	plan.Certificates = certs
	plan.Orphans = in.findOrphans(certs, zones, routed)
	sortSkipped(plan.Skipped)
	plan.Skipped = plan.Skipped[:min(len(plan.Skipped), maxSkippedHosts)]
	return plan, nil
}

// skip counts a hostname that gets no certificate, and keeps it if it is among the first.
func (p *Plan) skip(host SkippedHost) {
	p.SkipCounts[host.Reason]++
	if p.Skipped = append(p.Skipped, host); len(p.Skipped) < 2*maxSkippedHosts {
		return
	}
	sortSkipped(p.Skipped)
	p.Skipped = slices.Compact(p.Skipped)
	p.Skipped = p.Skipped[:min(len(p.Skipped), maxSkippedHosts)]
}

// zoneNames are the names that the hostnames of one zone need, except for those that cannot get
// a place.
type zoneNames struct {
	names map[string]struct{}
	// others are the names that compete for the places in sort order.
	others []string
	// last is the last one that still has a chance. It is empty while all have.
	last string
}

// add returns the names that have lost their chance. The names of existing certificates and the
// two of the zone itself are first, so they never do.
func (z *zoneNames) add(name string, first bool) (lost []string) {
	if _, ok := z.names[name]; ok {
		return nil
	}
	if !first && z.last != "" && name > z.last {
		return []string{name}
	}
	z.names[name] = struct{}{}
	if first {
		return nil
	}
	if z.others = append(z.others, name); len(z.others) < 2*maxNamesPerZone {
		return nil
	}
	slices.Sort(z.others)
	lost = slices.Clone(z.others[maxNamesPerZone:])
	z.others = z.others[:maxNamesPerZone]
	z.last = z.others[maxNamesPerZone-1]
	for _, name := range lost {
		delete(z.names, name)
	}
	return lost
}

// sorted returns the names in sort order.
func (z *zoneNames) sorted() []string { return sortedKeys(z.names) }

// places is how much room a certificate has.
type places struct {
	names, characters int
	// always are the names that the limit for the characters does not apply to. A listener may
	// use them, so Key Vault has taken them before.
	always []string
}

// length counts the characters of all names.
func length(names []string) (total int) {
	for _, name := range names {
		total += len(name)
	}
	return total
}

// capDNSNames returns those of one zone's names that get one of the places, if there are
// more names than that. Both lists are sorted.
//
// The names in the lists in first come first, one list after the other. In each of them, and
// among the rest, the zone's own wildcard and apex come first, then names an existing
// certificate already carries, the one most likely in use before the others, then the others
// in sort order. The cap applies to the zone as a whole under either grouping: it is what
// bounds how much issuance one zone can be made to ask for.
func capDNSNames(zone string, names []string, room places, first [][]string, existing map[string]int) []string {
	if len(names) <= room.names && length(names) <= room.characters {
		return names
	}
	list := func(name string) int {
		i := slices.IndexFunc(first, func(names []string) bool { return slices.Contains(names, name) })
		if i < 0 {
			return len(first)
		}
		return i
	}
	rank := func(name string) int {
		if name == "*."+zone || name == zone {
			return -1
		}
		if best, ok := existing[name]; ok {
			return best
		}
		return standing(ExistingCertificate{})
	}
	names = slices.Clone(names)
	slices.SortStableFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(list(a), list(b)), cmp.Compare(rank(a), rank(b)))
	})
	always := func(name string) bool { return slices.Contains(room.always, name) }
	for _, name := range names {
		if always(name) {
			room.characters -= len(name)
		}
	}
	fit := []string{} // Not nil, because status has to have a list.
	for _, name := range names {
		switch {
		case len(fit) >= room.names:
		case always(name):
			fit = append(fit, name)
		case len(name) <= room.characters:
			fit = append(fit, name)
			room.characters -= len(name)
		}
	}
	slices.Sort(fit)
	return fit
}

// routedNames has the DNS names of the existing certificates. For each of them it has the
// names that are planned, before any limit applies, for the discovered hostnames that it is
// good for.
//
// The two can differ. "shop.x.com" needs "*.x.com", until it is a zone of its own. The
// old name goes on serving it, and a listener may still use that.
type routedNames map[string]map[string]struct{}

func (r routedNames) add(host, planned string) {
	for _, name := range []string{host, wildcardFor(host)} {
		if r[name] != nil {
			r[name][planned] = struct{}{}
		}
	}
}

// need reports whether a hostname needs this name on a certificate with these other names,
// because the one that is planned for the hostname is not among them.
func (r routedNames) need(name string, others []string) bool {
	for planned := range r[name] {
		if !slices.Contains(others, planned) {
			return true
		}
	}
	return false
}

// anyOf reports whether a hostname that this name is good for needs one of these.
func (r routedNames) anyOf(name string, planned []string) bool {
	return slices.ContainsFunc(planned, func(other string) bool {
		_, ok := r[name][other]
		return ok
	})
}

// GoodFor reports whether a certificate with these names is good for a hostname.
func GoodFor(names []string, host string) bool {
	return slices.Contains(names, host) || slices.Contains(names, wildcardFor(host))
}

// wildcardFor returns the wildcard that is good for a hostname, or "" if that is one itself.
func wildcardFor(host string) string {
	_, parent, _ := strings.Cut(host, ".")
	if strings.HasPrefix(host, "*.") {
		return ""
	}
	return "*." + parent
}

// requiredName maps one discovered hostname to the SAN that must cover it.
func requiredName(host, zone string) (string, error) {
	if wildcard, ok := strings.CutPrefix(host, "*."); ok {
		// An explicit wildcard is taken as-is, provided the rest is a plain
		// hostname inside the zone.
		if strings.Contains(wildcard, "*") || !withinZone(wildcard, zone) {
			return "", ErrInvalidHost
		}
		return host, nil
	}
	if strings.Contains(host, "*") {
		return "", ErrInvalidHost
	}
	if host == zone {
		// The apex: "*.x.com" does not match "x.com", so it needs its own SAN.
		return host, nil
	}
	// A wildcard covers exactly one label, so the covering name is the parent.
	_, parent, ok := strings.Cut(host, ".")
	if !ok || parent == "" {
		return "", ErrInvalidHost
	}
	return "*." + parent, nil
}

// The limits Let's Encrypt applies to a name, which hold for every public CA in
// some form. https://github.com/letsencrypt/boulder/blob/main/policy/pa.go
//
// A name in DNS has at most 253 characters. The one that the CA looks up to see whether
// the domain is ours has to fit as well.
const (
	maxNameLength  = 253 - len("_acme-challenge.")
	maxNameLabels  = 10
	maxLabelLength = 63
)

// whyNotIssuable says why a public CA refuses a certificate with this name, or
// returns "" when it does not. One such name is enough to have the whole order
// refused, so the zone's other names could no longer be renewed. The rules
// apply to the name on the certificate without its "*.", not to the hostname:
// "pr--42.x.com" is fine, because all it needs is "*.x.com".
func whyNotIssuable(name string) string {
	base := strings.TrimPrefix(name, "*.")
	labels := strings.Split(base, ".")
	if len(base) > maxNameLength {
		return fmt.Sprintf("is longer than %d characters", maxNameLength)
	}
	if len(labels) > maxNameLabels {
		return fmt.Sprintf("has more than %d labels", maxNameLabels)
	}
	for _, label := range labels {
		if len(label) > maxLabelLength {
			return fmt.Sprintf("has a label longer than %d characters", maxLabelLength)
		}
		if len(label) < 4 || label[2:4] != "--" {
			continue
		}
		if label[:2] != "xn" {
			return fmt.Sprintf(`has "--" as the third and fourth character of the label %q, which is reserved`, label)
		}
		if decoded, err := idna.ToUnicode(label); err != nil || !norm.NFC.IsNormalString(decoded) {
			return fmt.Sprintf("has the label %q, which is not a valid international name", label)
		}
	}
	return ""
}

// group packs the SANs of each zone, which have to be sorted, into certificates. Each has
// the name that it would get as a new one, and they are sorted by that.
func group(planned map[string][]string, grouping Grouping) ([]CertificateRequest, error) {
	var certs []CertificateRequest

	for _, zone := range slices.Sorted(maps.Keys(planned)) {
		names := planned[zone]
		switch grouping {
		case GroupingPerZone:
			cert, err := newRequest(zone, grouping, perZoneNameSeed(zone, names), names)
			if err != nil {
				return nil, err
			}
			certs = append(certs, cert)
		case GroupingPerWildcard:
			apexes, wildcards := partitionApex(names)
			for _, wildcard := range wildcards {
				members := []string{wildcard}
				// Attach the apex to the wildcard that shares its domain, so
				// "x.com" rides along on the "*.x.com" certificate.
				if apex, ok := strings.CutPrefix(wildcard, "*."); ok {
					if contains(apexes, apex) {
						members = append(members, apex)
						apexes = remove(apexes, apex)
					}
				}
				cert, err := newRequest(zone, grouping, wildcard, members)
				if err != nil {
					return nil, err
				}
				certs = append(certs, cert)
			}
			for _, apex := range apexes {
				cert, err := newRequest(zone, grouping, apex, []string{apex})
				if err != nil {
					return nil, err
				}
				certs = append(certs, cert)
			}
		default:
			return nil, fmt.Errorf("unknown grouping %q", grouping)
		}
	}

	sort.SliceStable(certs, func(i, j int) bool { return certs[i].Name < certs[j].Name })
	return certs, nil
}

// perZoneNameSeed picks the SAN a new zone certificate is named after.
//
// The zone's own wildcard wins when it is covered, which is the ordinary case.
// Naming after the zone unconditionally would be a lie whenever "*.<zone>" is not
// actually a SAN: somebody would set up a listener for "*.x.com" with a
// "wildcard-x-com" that holds only "*.b.x.com", and every request to it would fail.
func perZoneNameSeed(zone string, names []string) string {
	if wildcard := "*." + zone; contains(names, wildcard) {
		return wildcard
	}
	// PrimaryDNSName already prefers a wildcard over a plain name and breaks
	// ties by sort order, which is exactly the choice to make here too.
	return PrimaryDNSName(names)
}

func newRequest(zone string, grouping Grouping, nameSeed string, dnsNames []string) (CertificateRequest, error) {
	name, err := DeriveVaultCertificateName(nameSeed)
	if err != nil {
		return CertificateRequest{}, err
	}
	sorted := append([]string(nil), dnsNames...)
	sort.Strings(sorted)
	return CertificateRequest{
		Name: name, Zone: zone, Covers: purpose(nameSeed, []string{zone}, grouping), DNSNames: sorted,
	}, nil
}

// applyLimit enforces MaxCertificates. Certificates that a listener may use come
// first, those of the last pass before the others that exist. Going by sort order
// alone would let an unrelated zone push one of them out, and it would get no new
// names from then on. No listener uses one that was never issued, so it gives its place
// back to one that was.
//
// A new certificate also has to wait for those of the last day that are not planned any more.
// Otherwise somebody who changes a hostname again and again would get a new one each time, and
// the limit would only say how many there are at once.
func (in PlanInput) applyLimit(certs []CertificateRequest, existing map[string]ExistingCertificate, zones []string) (kept, overflow []CertificateRequest, unused int) {
	max := in.MaxCertificates
	for _, have := range in.Existing {
		if have.isNew(in.Now) && !have.zoneGone(zones) && !slices.ContainsFunc(certs, func(cert CertificateRequest) bool { return cert.Name == have.Name }) {
			unused++
		}
	}
	if max <= 0 || len(certs)+unused <= max {
		return certs, nil, unused
	}
	ranked := slices.Clone(certs)
	rank := func(cert CertificateRequest) []int64 {
		have := existing[cert.Name]
		return []int64{unless(len(have.inUse()) > 0 && !have.over(in.Now)), int64(standing(have))}
	}
	slices.SortStableFunc(ranked, func(a, b CertificateRequest) int { return slices.Compare(rank(a), rank(b)) })
	for _, cert := range ranked {
		places := max
		if have, ok := existing[cert.Name]; !ok || have.over(in.Now) {
			places -= unused
		}
		if len(kept) < places {
			kept = append(kept, cert)
		} else {
			overflow = append(overflow, cert)
		}
	}
	slices.SortFunc(kept, byName)
	return kept, overflow, unused
}

// normalizeZones lowercases, de-duplicates and validates the allowlist.
func normalizeZones(zones []string) ([]string, error) {
	if len(zones) == 0 {
		return nil, fmt.Errorf("%w: at least one zone is required", ErrInvalidZone)
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(zones))
	for _, raw := range zones {
		zone := NormalizeHost(raw)
		if zone == "" {
			return nil, fmt.Errorf("%w: empty zone", ErrInvalidZone)
		}
		if err := checkIssuable(zone); err != nil {
			return nil, err
		}
		if _, dup := seen[zone]; dup {
			continue
		}
		seen[zone] = struct{}{}
		out = append(out, zone)
	}
	// Longest first, so "sub.x.com" wins over "x.com" for "a.sub.x.com".
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out, nil
}

// checkIssuable rejects zones at or above a public suffix, which is what stops
// a misconfiguration from ever requesting "*.com" or "*.co.uk".
func checkIssuable(zone string) error {
	if strings.Contains(zone, "*") {
		return fmt.Errorf("%w: %q must not contain a wildcard", ErrInvalidZone, zone)
	}
	suffix, _ := publicsuffix.PublicSuffix(zone)
	if zone == suffix {
		return fmt.Errorf("%w: %q is a public suffix; refusing to issue wildcards for it", ErrInvalidZone, zone)
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(zone); err != nil {
		return fmt.Errorf("%w: %q is not a registrable domain: %w", ErrInvalidZone, zone, err)
	}
	return nil
}

func longestMatchingZone(host string, zones []string) (string, bool) {
	// zones is pre-sorted longest-first.
	candidate := strings.TrimPrefix(host, "*.")
	for _, zone := range zones {
		if withinZone(candidate, zone) {
			return zone, true
		}
	}
	return "", false
}

func withinZone(host, zone string) bool {
	return host == zone || strings.HasSuffix(host, "."+zone)
}

// SplitListenerHostnames chunks SANs into Application Gateway listener-sized
// groups, honouring the five-host-names-per-listener cap.
func SplitListenerHostnames(names []string) [][]string {
	var out [][]string
	for start := 0; start < len(names); start += MaxListenerHostnames {
		end := min(start+MaxListenerHostnames, len(names))
		out = append(out, append([]string(nil), names[start:end]...))
	}
	return out
}

func partitionApex(names []string) (apexes, wildcards []string) {
	for _, name := range names {
		if strings.HasPrefix(name, "*.") {
			wildcards = append(wildcards, name)
		} else {
			apexes = append(apexes, name)
		}
	}
	return apexes, wildcards
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// sortSkipped puts the hostnames inside a zone first. Status shows only the
// first of them, and in a large cluster most hostnames belong to somebody else.
func sortSkipped(skipped []SkippedHost) {
	sort.SliceStable(skipped, func(i, j int) bool {
		if outside := skipped[i].Reason == ReasonOutsideAllowlist; outside != (skipped[j].Reason == ReasonOutsideAllowlist) {
			return !outside
		}
		if skipped[i].Host != skipped[j].Host {
			return skipped[i].Host < skipped[j].Host
		}
		return skipped[i].Reason < skipped[j].Reason
	})
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func remove(list []string, drop string) []string {
	out := list[:0]
	for _, item := range list {
		if item != drop {
			out = append(out, item)
		}
	}
	return out
}
