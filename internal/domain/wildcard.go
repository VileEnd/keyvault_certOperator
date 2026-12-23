package domain

import (
	"fmt"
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

// MaxListenerHostnames is Application Gateway's hard cap on host names per
// multi-site HTTPS listener. A certificate may carry more SANs than this; the
// names simply have to be spread across several listeners.
const MaxListenerHostnames = 5

// CertificateRequest is one certificate the cluster needs: a name, the zone it
// belongs to, and the SANs it must cover.
type CertificateRequest struct {
	// Name is the Key Vault certificate name and the cert-manager Certificate name.
	Name string
	// Zone is the allowlisted zone this certificate was planned under.
	Zone string
	// DNSNames are the SANs, sorted, e.g. ["*.x.com", "x.com"].
	DNSNames []string
	// KeptNames are the SANs it carries beyond those, sorted; see keptNames.
	KeptNames []string
}

// AllNames returns every SAN the certificate must carry, sorted.
func (c CertificateRequest) AllNames() []string {
	names := append(append([]string(nil), c.DNSNames...), c.KeptNames...)
	sort.Strings(names)
	return names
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
)

var skipMessages = map[SkipReason]string{
	ReasonOutsideAllowlist: "hostname is not inside any configured zone",
	ReasonMalformed:        "hostname is malformed or not a usable wildcard",
	ReasonNotIssuable:      "a public CA would refuse the certificate because of this name",
	ReasonMaxCertificates:  "maxCertificates reached; certificate not planned",
	ReasonMaxDNSNames:      "the zone's certificate already carries the maximum of 100 names; hostname not covered",
}

// Uncovered counts the hostnames inside a zone that get no certificate, by reason.
// Every reason is in the result, also with 0. A hostname outside of all zones is
// none of the policy's business and does not count.
func Uncovered(skipped []SkippedHost) map[SkipReason]int {
	counts := map[SkipReason]int{}
	for reason := range skipMessages {
		if reason != ReasonOutsideAllowlist {
			counts[reason] = 0
		}
	}
	for _, host := range skipped {
		if _, ok := counts[host.Reason]; ok {
			counts[host.Reason]++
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
	// At a limit they come first: MaxCertificates turns away a new certificate
	// rather than one that exists, and MaxDNSNamesPerCertificate a new name
	// rather than one the certificate already carries. Otherwise a zone or a
	// hostname that merely sorts early would push out one that is being served.
	//
	// They also decide which names a certificate keeps, see keptNames, and which
	// certificates are orphans.
	Existing []ExistingCertificate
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

// Plan is the desired certificate state derived from discovered hostnames.
type Plan struct {
	Certificates []CertificateRequest
	Skipped      []SkippedHost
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
//  3. MaxCertificates caps the plan; the overflow is reported, not issued.
//  4. MaxDNSNamesPerCertificate caps the names under one zone, likewise.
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

	var plan Plan
	// zone -> set of required DNS names
	required := map[string]map[string]struct{}{}
	// The same names in one set, before any limit applies.
	routed := map[string]struct{}{}

	existing := make(map[string]ExistingCertificate, len(in.Existing))
	requested, issued := map[string]struct{}{}, map[string]struct{}{}
	for _, cert := range in.Existing {
		existing[cert.Name] = cert
		for _, name := range normalized(cert.DNSNames) {
			requested[name] = struct{}{}
		}
		for _, name := range normalized(cert.Issued) {
			issued[name] = struct{}{}
		}
	}

	hosts := in.Hosts
	if in.IssueZoneWildcards {
		// Seeded rather than special-cased downstream: "*.zone" is a hostname
		// like any other, so it picks up the guards, the grouping and the
		// naming without a second code path that could drift from the first.
		seeded := make([]string, 0, len(zones)+len(hosts))
		for _, zone := range zones {
			seeded = append(seeded, "*."+zone)
		}
		hosts = append(seeded, hosts...)
	}

	for _, raw := range hosts {
		host := NormalizeHost(raw)
		if host == "" {
			continue
		}

		zone, ok := longestMatchingZone(host, zones)
		if !ok {
			plan.Skipped = append(plan.Skipped, SkippedHost{Host: host, Reason: ReasonOutsideAllowlist})
			continue
		}

		name, err := requiredName(host, zone)
		if err != nil {
			plan.Skipped = append(plan.Skipped, SkippedHost{Host: host, Reason: ReasonMalformed})
			continue
		}

		// A name that has been issued before is fine, whatever the rules say: the
		// CA may be a private one.
		if _, ok := issued[name]; !ok {
			if problem := whyNotIssuable(name); problem != "" {
				plan.Skipped = append(plan.Skipped, SkippedHost{
					Host: host, Reason: ReasonNotIssuable, Detail: name + " " + problem,
				})
				continue
			}
		}

		if required[zone] == nil {
			required[zone] = map[string]struct{}{}
		}
		required[zone][name] = struct{}{}
		routed[name] = struct{}{}
	}

	grouping := in.Grouping
	if grouping == "" {
		grouping = GroupingPerZone
	}
	for zone, names := range required {
		kept, dropped := capDNSNames(zone, names, requested)
		required[zone] = kept
		for _, name := range dropped {
			plan.Skipped = append(plan.Skipped, SkippedHost{Host: name, Reason: ReasonMaxDNSNames})
		}
	}

	certs, err := group(required, grouping)
	if err != nil {
		return Plan{}, err
	}

	certs, overflow := applyLimit(certs, in.MaxCertificates, existing)
	for _, cert := range overflow {
		for _, name := range cert.DNSNames {
			plan.Skipped = append(plan.Skipped, SkippedHost{Host: name, Reason: ReasonMaxCertificates})
		}
	}

	for i, cert := range certs {
		if have, ok := existing[cert.Name]; ok {
			certs[i].KeptNames = in.keptNames(cert.DNSNames, have, zones, routed)
		}
	}

	plan.Certificates = certs
	plan.Orphans = findOrphans(certs, in.Existing, zones, routed)
	sortSkipped(plan.Skipped)
	return plan, nil
}

// capDNSNames bounds one zone's names to MaxDNSNamesPerCertificate.
//
// The zone's own wildcard and apex come first, then names an existing
// certificate already carries, then the rest in sort order. The cap applies to
// the zone as a whole under either grouping: it is what bounds how much
// issuance one zone can be made to ask for.
func capDNSNames(zone string, names, existing map[string]struct{}) (kept map[string]struct{}, dropped []string) {
	if len(names) <= MaxDNSNamesPerCertificate {
		return names, nil
	}

	sorted := sortedKeys(names)
	rank := func(name string) int {
		if name == "*."+zone || name == zone {
			return 0
		}
		if _, ok := existing[name]; ok {
			return 1
		}
		return 2
	}
	sort.SliceStable(sorted, func(i, j int) bool { return rank(sorted[i]) < rank(sorted[j]) })

	kept = make(map[string]struct{}, MaxDNSNamesPerCertificate)
	for _, name := range sorted[:MaxDNSNamesPerCertificate] {
		kept[name] = struct{}{}
	}
	return kept, sorted[MaxDNSNamesPerCertificate:]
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
const (
	maxNameLength  = 253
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

// group packs required SANs into certificates.
func group(required map[string]map[string]struct{}, grouping Grouping) ([]CertificateRequest, error) {
	var certs []CertificateRequest

	zones := make([]string, 0, len(required))
	for zone := range required {
		zones = append(zones, zone)
	}
	sort.Strings(zones)

	for _, zone := range zones {
		names := sortedKeys(required[zone])
		switch grouping {
		case GroupingPerZone:
			cert, err := newRequest(zone, perZoneNameSeed(zone, names), names)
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
				cert, err := newRequest(zone, wildcard, members)
				if err != nil {
					return nil, err
				}
				certs = append(certs, cert)
			}
			for _, apex := range apexes {
				cert, err := newRequest(zone, apex, []string{apex})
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
	return resolveNameCollisions(certs), nil
}

// perZoneNameSeed picks the SAN a zone certificate should be named after.
//
// The zone's own wildcard wins when it is covered, which is the ordinary case
// and keeps the name an Application Gateway listener is already configured
// with. Naming after the zone unconditionally would be a lie whenever
// "*.<zone>" is not actually a SAN: a certificate holding only "*.b.x.com"
// would still be called "wildcard-x-com", and wiring that onto an "*.x.com"
// listener fails every request the listener accepts.
//
// The consequence to know about is that discovering "*.<zone>" later renames
// the certificate, leaving the old one as an orphan. Setting
// issueZoneWildcards pins the name, because the zone wildcard is then always
// covered.
func perZoneNameSeed(zone string, names []string) string {
	if wildcard := "*." + zone; contains(names, wildcard) {
		return wildcard
	}
	// PrimaryDNSName already prefers a wildcard over a plain name and breaks
	// ties by sort order, which is exactly the choice to make here too.
	return PrimaryDNSName(names)
}

func newRequest(zone, nameSeed string, dnsNames []string) (CertificateRequest, error) {
	name, err := DeriveVaultCertificateName(nameSeed)
	if err != nil {
		return CertificateRequest{}, err
	}
	sorted := append([]string(nil), dnsNames...)
	sort.Strings(sorted)
	return CertificateRequest{Name: name, Zone: zone, DNSNames: sorted}, nil
}

// resolveNameCollisions makes derived names unique. The "." to "-" mapping is
// not injective, so "foo.example.com" and "foo-example.com" would otherwise
// share a Key Vault object.
func resolveNameCollisions(certs []CertificateRequest) []CertificateRequest {
	seen := map[string]struct{}{}
	for i, cert := range certs {
		name := cert.Name
		if _, taken := seen[name]; taken {
			name = DisambiguateVaultName(name, strings.Join(cert.DNSNames, ","))
		}
		// Registered under the name actually used, not the one it collided
		// with, so a disambiguated name cannot silently collide in its turn.
		seen[name] = struct{}{}
		certs[i].Name = name
	}
	return certs
}

// applyLimit enforces MaxCertificates, preferring certificates that already
// exist over ones that would be new.
//
// Truncating the sorted plan instead is what the cap used to do, and it evicts
// whichever name happens to sort last. The evicted certificate then gets no new
// names although it is being served, and all that because of an unrelated zone.
// Overflowing the *new* certificate says the same thing ("you are at the cap")
// without that.
func applyLimit(certs []CertificateRequest, max int, existing map[string]ExistingCertificate) (kept, overflow []CertificateRequest) {
	if max <= 0 || len(certs) <= max {
		return certs, nil
	}

	// Two passes over the already-sorted plan: existing certificates claim
	// their slots first, then whatever room is left goes to new ones. Both walk
	// the plan in order, so lowering MaxCertificates drops deterministically
	// rather than arbitrarily.
	keep := make(map[string]struct{}, max)
	for _, cert := range certs {
		if len(keep) == max {
			break
		}
		if _, ok := existing[cert.Name]; ok {
			keep[cert.Name] = struct{}{}
		}
	}
	for _, cert := range certs {
		if len(keep) == max {
			break
		}
		keep[cert.Name] = struct{}{}
	}

	for _, cert := range certs {
		if _, ok := keep[cert.Name]; ok {
			kept = append(kept, cert)
		} else {
			overflow = append(overflow, cert)
		}
	}
	return kept, overflow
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
