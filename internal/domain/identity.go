package domain

import (
	"cmp"
	"slices"
	"strings"
)

// purpose says what the certificate with this DNS name on it is for: the zone of the
// name or its domain, depending on the grouping. "x.com" and "*.x.com" have the same
// domain, because they share a certificate. It is "" for a name outside of all zones.
func purpose(dnsName string, zones []string, grouping Grouping) string {
	zone, ok := longestMatchingZone(dnsName, zones)
	switch {
	case !ok:
		return ""
	case grouping == GroupingPerWildcard:
		return "name:" + strings.TrimPrefix(dnsName, "*.")
	default:
		return "zone:" + zone
	}
}

// purposeOf says what an existing certificate is for, or "" if nobody can tell.
//
// If all of its names have the same purpose, then that is its purpose too. What it
// says itself can be out of date, because the zones may have changed. But that counts
// if it has names of other certificates as well, see keptNames.
func purposeOf(have ExistingCertificate, zones []string, grouping Grouping) string {
	if what := samePurpose(have.names(), zones, grouping); what != "" {
		return what
	}
	if _, domain, _ := strings.Cut(have.Covers, ":"); purpose(domain, zones, grouping) == have.Covers {
		return have.Covers
	}
	return ""
}

// samePurpose returns the purpose that all of these names have, or "".
func samePurpose(names, zones []string, grouping Grouping) string {
	if all := purposes(names, zones, grouping); len(all) == 1 {
		return all[0]
	}
	return ""
}

// purposes returns the purposes of these names, sorted and without repetitions.
func purposes(names, zones []string, grouping Grouping) []string {
	var all []string
	for _, name := range names {
		all = append(all, purpose(name, zones, grouping))
	}
	slices.Sort(all)
	return slices.Compact(all)
}

// nameCertificates gives each planned certificate the name of the existing one that
// it continues, and a new name if there is none. Then it sorts them by name.
//
// A listener finds its certificate by name, and only a person can change the
// listener. So a certificate keeps its name whatever is on it, and a name never goes
// to another certificate, not even while its own is not planned or after it was pruned.
//
// A planned certificate continues one with the same purpose. The names in use may tell
// another one than those it asks for, if the CA refused these. Then both count. If nobody
// can tell the purpose, because an older version made the certificate or because there is
// no such zone any more, it continues one that shares a DNS name with it.
//
// An existing one can have only names of other certificates in use, while its own ones wait or
// are left out, see renewable and leaveOutImplied. It goes on with the purpose that it had if it
// was on the last list, or if these names are good for its own ones. But if they are not, and no
// other certificate exists for their purpose, it goes on with that. One that has expired and that
// nothing renews does not count.
//
// A new one does not get a name that another policy uses for something else. If it is for
// the same, that policy may have been deleted and created again as this one.
func (in PlanInput) nameCertificates(certs []CertificateRequest, zones []string, grouping Grouping) {
	type match struct {
		cert int
		name string
		rank []int64 // The lowest one wins.
	}
	var matches []match
	planned, exists, onList := map[string][]string{}, map[string]bool{}, map[string]bool{}
	for _, cert := range certs {
		planned[cert.Covers] = cert.DNSNames
	}
	// serves reports whether a listener can use it for every name that is planned for this purpose.
	serves := func(have ExistingCertificate, what string) bool {
		inUse := have.inUse()
		return !slices.ContainsFunc(planned[what], func(name string) bool { return !GoodFor(inUse, name) })
	}
	for _, have := range in.Existing {
		// One that was pruned before 0.5.1 does not say what it is for, but its names do. It counts if
		// a listener can use it for all of that. One from before 0.4.0 that is still there does not say
		// it either, but cert-manager renews that in any case.
		what := purposeOf(have, zones, grouping)
		if !have.over(in.Now) && (have.Covers != "" || have.Gone && serves(have, what)) {
			exists[cmp.Or(have.Covers, what)] = true
		}
		if have.Required {
			onList[have.Covers] = true
		}
	}
	for _, have := range in.Existing {
		what := purposeOf(have, zones, grouping)
		used := samePurpose(have.inUse(), zones, grouping)
		asksFor := purposes(have.names(), zones, grouping)
		good := serves(have, have.Covers)
		goesOnAs := have.Covers
		if !good && planned[used] != nil && !exists[used] {
			goesOnAs = used
		}
		lastUse := int64(0)
		if have.Gone && what != "" {
			// What is in use gets renewed, so it expires last, unless a retained one was
			// renewed after it.
			lastUse = have.NotAfter.Unix()
		}
		for i, cert := range certs {
			known := cert.Covers == what || cert.Covers == used
			byNames := known || have.Covers == cert.Covers && good || canContinue(cert, have, what, zones)
			wasFor := have.Required && have.Covers == cert.Covers
			if !byNames && !wasFor {
				continue
			}
			asksForAnother := slices.ContainsFunc(asksFor, func(other string) bool {
				return other != cert.Covers && planned[other] != nil
			})
			// Each of the two has its own certificate, so they do not swap.
			hasAnother := have.Covers != cert.Covers && planned[have.Covers] != nil && onList[cert.Covers]
			matches = append(matches, match{cert: i, name: have.Name, rank: []int64{
				// The last list comes first, because people were told to use what is on it. An
				// older version may have given another one the name since this was written down.
				unless(have.Required),
				unless(!hasAnother),
				unless(byNames),
				unless(len(have.inUse()) > 0), // No listener uses one that was never issued.
				unless(goesOnAs == cert.Covers),
				int64(standing(have)),
				unless(known), // To know the purpose is better than to guess it.
				-lastUse,
				// If it also asks for names of another planned certificate, it can be that one.
				unless(!asksForAnother),
				unless(have.Name == cert.Name),
				int64(-shared(cert, have)),
				int64(len(have.names())),
				have.Created.Unix(),
			}})
		}
	}
	slices.SortFunc(matches, func(a, b match) int {
		return cmp.Or(slices.Compare(a.rank, b.rank), strings.Compare(a.name, b.name), cmp.Compare(a.cert, b.cert))
	})

	continued := make([]bool, len(certs))
	taken := map[string]bool{}
	for _, m := range matches {
		if !continued[m.cert] && !taken[m.name] {
			certs[m.cert].Name, continued[m.cert], taken[m.name] = m.name, true, true
		}
	}

	for _, have := range in.Existing {
		taken[have.Name] = true
	}
	takenByOthers := func(cert CertificateRequest) bool {
		return slices.ContainsFunc(in.Others, func(have ExistingCertificate) bool {
			return have.Name == cert.Name &&
				(!canContinue(cert, have, purposeOf(have, zones, grouping), zones) ||
					shared(cert, have) == 0 && namedDifferently(cert, have))
		})
	}
	for i, cert := range certs {
		if continued[i] {
			continue
		}
		// "foo.example.com" and "foo-example.com" lead to the same name, and to the
		// same place in Key Vault, so the second one gets a digest.
		for seed := cert.Covers; taken[certs[i].Name] || takenByOthers(certs[i]); seed += "#" {
			certs[i].Name = DisambiguateVaultName(cert.Name, seed)
		}
		taken[certs[i].Name] = true
	}
	slices.SortFunc(certs, byName)
}

func byName(a, b CertificateRequest) int { return strings.Compare(a.Name, b.Name) }

// canContinue reports whether a planned certificate can continue an existing one. what
// is its purpose, see purposeOf.
func canContinue(cert CertificateRequest, have ExistingCertificate, what string, zones []string) bool {
	if what != "" {
		return what == cert.Covers
	}
	if len(have.names()) == 0 {
		return have.Name == cert.Name // Nothing else is known about it.
	}
	// One with a name that the zones no longer allow is not taken over. As an orphan it
	// goes on serving that name. Nobody uses a name that was never issued.
	return shared(cert, have) > 0 && !slices.ContainsFunc(have.inUse(), func(name string) bool {
		_, allowed := longestMatchingZone(name, zones)
		return !allowed
	})
}

// namedDifferently reports whether two certificates with the same name have it from
// different DNS names, such as "*.a.b.x.com" and "*.a-b.x.com".
func namedDifferently(cert CertificateRequest, have ExistingCertificate) bool {
	return slices.ContainsFunc(have.names(), func(dnsName string) bool {
		name, err := DeriveVaultCertificateName(dnsName)
		return err == nil && name == have.Name && !slices.Contains(cert.DNSNames, dnsName)
	})
}

// standing is lower the more likely it is that a listener uses the certificate.
func standing(have ExistingCertificate) int {
	switch {
	case have.Required:
		return 0
	case have.Gone:
		return 2
	case have.Name != "":
		return 1
	default:
		return 3 // It does not exist.
	}
}

// shared counts the DNS names that a planned and an existing certificate have in
// common.
func shared(cert CertificateRequest, have ExistingCertificate) int {
	names := have.names()
	count := 0
	for _, name := range cert.DNSNames {
		if slices.Contains(names, name) {
			count++
		}
	}
	return count
}

func unless(ok bool) int64 {
	if ok {
		return 0
	}
	return 1
}
