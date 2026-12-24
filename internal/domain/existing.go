package domain

import (
	"slices"
	"strings"
	"time"
)

// ExistingCertificate is a certificate the policy generated earlier, as far as
// the planner needs to know it.
type ExistingCertificate struct {
	// Name is the name of the Certificate and of its Key Vault certificate.
	Name string
	// Covers says what it is for, see CertificateRequest. It is empty on one that a
	// version before 0.4.0 wrote last.
	Covers string
	// Created is when the certificate was first asked for.
	Created time.Time
	// Required means that the last pass planned it, so a listener has probably been
	// set up with it.
	Required bool
	// DNSNames are the names the Certificate asks for.
	DNSNames []string
	// Issued are the names on the certificate in Key Vault. A listener may be
	// serving any of them.
	Issued []string
	// InSecret are the names on the certificate in its Secret. They tell what is in Key
	// Vault if the sync resource does not.
	InSecret []string
	// Gone means that it was pruned, or that somebody deleted it. Its Secret and the
	// certificate in Key Vault are left, and a listener may go on using that.
	Gone bool
	// RenewalTime is since when, or from when on, the certificate has to be issued
	// again. Zero means that it is not known.
	RenewalTime time.Time
	// IssuingSince is when the running issuance began. Zero means none is running.
	IssuingSince time.Time
	// NotAfter is when the certificate expires. Zero means that it is not known.
	NotAfter time.Time
	// Failed means that the last issuance failed and that the certificate asks
	// for something it does not have yet.
	Failed bool
	// RenewalFailed means that the last issuance failed, also if the certificate is
	// still good.
	RenewalFailed bool
}

// names returns the DNS names that the certificate is meant to have, or the ones it
// has if its Certificate is gone.
func (c ExistingCertificate) names() []string {
	if len(c.DNSNames) == 0 {
		return c.inUse()
	}
	return normalized(c.DNSNames)
}

// inUse returns the DNS names that a listener may be serving.
func (c ExistingCertificate) inUse() []string {
	if len(c.Issued) == 0 {
		return normalized(c.InSecret)
	}
	return normalized(c.Issued)
}

// over reports whether no listener can use the certificate any more: nothing renews it, and
// it has expired.
func (c ExistingCertificate) over(now time.Time) bool {
	return c.Gone && !c.NotAfter.IsZero() && now.After(c.NotAfter)
}

// Orphan is an existing certificate that is not planned any more.
type Orphan struct {
	Name string
	// Removable means that nothing depends on it: for each hostname that it is good
	// for, the certificate that is planned now is in Key Vault. One that is good for no
	// routed hostname is removable as well.
	Removable bool
	// ZoneGone means that the zones allow none of its names any more, so it is not
	// for a lack of hostnames that it is no longer planned.
	ZoneGone bool
}

// nameChangeWindow is how long before its renewal a certificate may lose a name,
// so that one issuance covers both. It is also how long an issuance may run
// before it counts as stuck.
const nameChangeWindow = time.Hour

// mayLoseNames reports whether this is the moment to leave out a name that
// nothing routes any more. A changed list is issued again at once, so that waits
// for the next renewal. It does not wait when an issuance failed or is stuck,
// because the name may be the reason. But if a name that never got issued leaves now,
// that is more likely to be it.
func (c ExistingCertificate) mayLoseNames(planned []string, now time.Time) bool {
	inUse := c.inUse()
	newOneLeaves := slices.ContainsFunc(c.names(), func(name string) bool {
		return !slices.Contains(inUse, name) && !slices.Contains(planned, name)
	})
	switch {
	case c.Failed && !newOneLeaves:
		return true
	case !c.IssuingSince.IsZero():
		return c.stuck(now) && !newOneLeaves
	case c.RenewalTime.IsZero():
		return false
	default:
		return now.Add(nameChangeWindow).After(c.RenewalTime)
	}
}

// stuck reports whether an issuance has been running for too long.
func (c ExistingCertificate) stuck(now time.Time) bool {
	return !c.IssuingSince.IsZero() && now.Sub(c.IssuingSince) > nameChangeWindow
}

// runsOut reports whether the certificate cannot be renewed, and this many quarters of
// the time that was left for it are over. One that nobody has tried to renew is fine:
// the cluster may have been switched off.
func (c ExistingCertificate) runsOut(now time.Time, quarters time.Duration) bool {
	if !c.RenewalFailed && !c.stuck(now) || c.RenewalTime.IsZero() || c.NotAfter.IsZero() {
		return false
	}
	return now.After(c.RenewalTime.Add(c.NotAfter.Sub(c.RenewalTime) / 4 * quarters))
}

// renewable splits the names that are planned for a certificate into those to ask for now
// and those that have to wait.
//
// If it cannot be renewed, a name that is not in use yet may be the reason, and without a
// renewal the listener loses all the others. So once half of the time for it is over, the
// new ones wait. After the renewal the certificate does not run out any more, and they get
// another try.
func (c ExistingCertificate) renewable(planned []string, now time.Time) (names, waiting []string) {
	if !c.runsOut(now, 2) {
		return planned, nil
	}
	return c.split(planned)
}

// split tells the names that are in use from the new ones.
func (c ExistingCertificate) split(names []string) (used, fresh []string) {
	inUse := c.inUse()
	used = []string{} // Not nil, because status has to have a list.
	for _, name := range names {
		if slices.Contains(inUse, name) {
			used = append(used, name)
		} else {
			fresh = append(fresh, name)
		}
	}
	return used, fresh
}

// keptNames returns what a certificate goes on carrying beyond the names it is
// planned for.
//
// A route that disappears for a moment, a new zone inside an old one and a new
// grouping all take names away from a certificate. A listener may still use it
// for them, and only a person can change the listener. So a name that is in Key
// Vault stays: for good while something routes it, and otherwise until the
// moment that mayLoseNames picks. A pass that may have missed routes takes
// nothing away. Whatever the zones no longer allow, and whatever never got into
// Key Vault, leaves at once.
//
// All of that ends when the certificate runs out, because one of these names may be
// the reason. Without a renewal, the listener loses every name. While new names wait,
// one of them is more likely, see renewable. So these get some more time. They always get
// a try without the new ones, also if the operator learns only now that time runs out.
func (in PlanInput) keptNames(cert CertificateRequest, have ExistingCertificate, zones []string, routed routedNames, waiting []string) []string {
	inUse, asksFor, inSecret := have.inUse(), have.names(), normalized(have.InSecret)
	givenUp := have.runsOut(in.Now, 3) || len(waiting) == 0 && have.runsOut(in.Now, 2)
	if used, fresh := have.split(asksFor); len(used) > 0 && len(fresh) > 0 {
		givenUp = false
	}
	trying := !have.IssuingSince.IsZero() && !have.stuck(in.Now)
	mayLose := in.DiscoveryComplete && have.mayLoseNames(slices.Concat(cert.DNSNames, waiting), in.Now)

	var kept, unrouted []string
	for _, name := range inUse {
		if slices.Contains(cert.DNSNames, name) {
			continue
		}
		if givenUp && (!trying || !slices.Contains(asksFor, name)) {
			continue
		}
		if _, allowed := longestMatchingZone(name, zones); !allowed {
			continue
		}
		// If it was left out for its wildcard, it can come back until that is in use.
		wildcard := wildcardFor(name)
		asked := slices.Contains(asksFor, name) ||
			slices.Contains(asksFor, wildcard) && !slices.Contains(inUse, wildcard)
		if routed.need(name, cert.DNSNames) {
			// Its route may have been gone for a moment. If the certificate has been renewed
			// without it since then, it is too late.
			renewed := len(inSecret) > 0 && !slices.Contains(inSecret, name)
			if asked || !renewed {
				kept = append(kept, name)
			}
		} else if asked && !mayLose {
			unrouted = append(unrouted, name)
		}
	}

	// When there is not enough room, the routed ones matter more. A new name has to wait
	// until one of them leaves, unless nobody can use the certificate any more.
	first := shared(cert, have)
	if have.over(in.Now) {
		first = len(cert.DNSNames)
	}
	kept = append(kept, unrouted...)
	kept = kept[:min(len(kept), max(0, MaxDNSNamesPerCertificate-first))]
	slices.Sort(kept)
	return kept
}

// findOrphans lists the existing certificates that are not planned any more.
func findOrphans(certs []CertificateRequest, existing []ExistingCertificate, zones []string, routed routedNames) []Orphan {
	planned := make(map[string][]string, len(certs))
	for _, cert := range certs {
		planned[cert.Name] = cert.DNSNames
	}

	// The names that are planned for a certificate, if the one in Key Vault is good for them.
	served := map[string]struct{}{}
	for _, have := range existing {
		issued := normalized(have.Issued)
		for _, name := range planned[have.Name] {
			if GoodFor(issued, name) {
				served[name] = struct{}{}
			}
		}
	}

	var orphans []Orphan
	for _, have := range existing {
		if _, ok := planned[have.Name]; ok || have.Gone {
			continue
		}
		orphan := Orphan{Name: have.Name, Removable: true, ZoneGone: true}
		for _, name := range normalized(append(slices.Clone(have.DNSNames), have.Issued...)) {
			for planned := range routed[name] {
				if _, ok := served[planned]; !ok {
					orphan.Removable = false
				}
			}
			if _, allowed := longestMatchingZone(name, zones); allowed {
				orphan.ZoneGone = false
			}
		}
		orphans = append(orphans, orphan)
	}
	slices.SortFunc(orphans, func(a, b Orphan) int { return strings.Compare(a.Name, b.Name) })
	return orphans
}

// normalized returns the names in one spelling, sorted and without repetitions.
func normalized(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, NormalizeHost(name))
	}
	slices.Sort(out)
	return slices.Compact(out)
}
