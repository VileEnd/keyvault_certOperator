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
	// NameChanges are the last times that the operator changed DNSNames, at most
	// MaxNameChanges of them, the newest one at the end.
	NameChanges []time.Time
	// ReadySince is since when the certificate has all that it asks for. Zero means that it
	// has not.
	ReadySince time.Time
	// Behind means that cert-manager has not looked at the last change of the Certificate yet.
	Behind bool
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

// latest returns the DNS names on the newest certificate, which Key Vault has or gets in a
// moment.
func (c ExistingCertificate) latest() []string {
	if len(c.InSecret) == 0 {
		return normalized(c.Issued)
	}
	return normalized(c.InSecret)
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
	// routed hostname is removable as well. But one that is new stays for a day, because
	// MaxCertificates could not count it otherwise.
	Removable bool
	// OnlyNew means that it is not removable for no other reason than that it is new.
	OnlyNew bool
	// ZoneGone means that the zones allow none of its names any more, so it is not
	// for a lack of hostnames that it is no longer planned.
	ZoneGone bool
}

// nameChangeWindow is how long before its renewal a certificate may lose a name,
// so that one issuance covers both. It is also how long an issuance may run
// before it counts as stuck.
const nameChangeWindow = time.Hour

// Each change of the names is a new order at the CA, which accepts only so many. The hostnames
// come from whoever may create a route, so these limits apply to how often they change.
const (
	// orderGrace is how long names may still change after an issuance began.
	orderGrace = 5 * time.Minute
	// namePause is the least time between two changes.
	namePause = time.Minute
	// MaxNameChanges is how often the names of one certificate may change within newFor.
	MaxNameChanges = 10
	// newFor is how long a change counts, and how long a certificate that is not planned any more
	// still takes one of the places of MaxCertificates.
	newFor = 24 * time.Hour
)

// mayLoseNames reports whether this is the moment to leave out a name that
// nothing routes any more. A changed list is issued again at once, so that waits
// for the next renewal. It does not wait when an issuance failed or is stuck,
// because the name may be the reason. But if a name that never got issued leaves now,
// that is more likely to be it, and the others get one more try.
func (c ExistingCertificate) mayLoseNames(planned []string, now time.Time) bool {
	inUse := c.inUse()
	newOneLeaves := slices.ContainsFunc(c.names(), func(name string) bool {
		return !slices.Contains(inUse, name) && !slices.Contains(planned, name)
	})
	switch {
	case c.trying(now):
		return false
	case c.Failed || c.stuck(now):
		return !newOneLeaves
	default:
		return !c.RenewalTime.IsZero() && now.Add(nameChangeWindow).After(c.RenewalTime)
	}
}

// stuck reports whether an issuance has been running for too long.
func (c ExistingCertificate) stuck(now time.Time) bool {
	return !c.IssuingSince.IsZero() && now.Sub(c.IssuingSince) > nameChangeWindow
}

// trying reports whether an issuance is running that is not stuck, or may begin in a moment. If
// the names change while one is running, it goes on with the new ones, and IssuingSince stays as it
// was. But once they are what the certificate has, that is ready, so the time counts from then on.
func (c ExistingCertificate) trying(now time.Time) bool {
	return c.Behind || now.Sub(c.ReadySince) <= nameChangeWindow || !c.IssuingSince.IsZero() && !c.stuck(now)
}

// ordering reports whether the CA is working on the names that the certificate asks for, so that
// they should stay as they are. With each change, cert-manager begins again. The hostnames come
// from whoever may create a route, and without this, somebody whose routes change every few
// minutes could keep the certificate from being renewed until it expires.
//
// At the beginning, names may still change, because the routes of a new app come one after the
// other, but only once a minute, or once an hour if they have changed often. And an order that takes too long may do so because of one of its
// names, so after that time they may change once. Then the same time counts again.
func (c ExistingCertificate) ordering(now time.Time) bool {
	began, changed := c.IssuingSince, c.namesChanged(now)
	pause := namePause
	if c.changedOften(now) {
		pause = nameChangeWindow
	}
	if !changed.IsZero() && now.Sub(changed) < pause {
		return true
	}
	if began.IsZero() && c.Behind {
		began = changed // cert-manager begins in a moment.
	}
	if began.IsZero() || now.Sub(began) < orderGrace {
		return false
	}
	if changed.After(began) {
		began = changed
	}
	return now.Sub(began) <= nameChangeWindow
}

// namesChanged returns when the names last changed, or zero if nobody knows. Whoever may edit the
// Certificate can write a time in the future. That would never be over, so it does not count.
func (c ExistingCertificate) namesChanged(now time.Time) (last time.Time) {
	for _, changed := range c.NameChanges {
		if changed.After(last) && !changed.After(now) {
			last = changed
		}
	}
	return last
}

// changesTooOften reports whether the names have changed so often that new ones have to wait.
// Otherwise somebody with a new hostname every few minutes could use up what the CA issues for
// the domain. When the certificate is renewed in any case, or was never issued, only the pause
// between two changes gets longer, see ordering.
func (c ExistingCertificate) changesTooOften(now time.Time) bool {
	return c.changedOften(now) && (c.RenewalTime.IsZero() || !now.Add(nameChangeWindow).After(c.RenewalTime))
}

// changedOften reports whether the names have changed MaxNameChanges times within newFor.
func (c ExistingCertificate) changedOften(now time.Time) bool {
	recent := 0
	for _, changed := range c.NameChanges {
		if !changed.After(now) && now.Sub(changed) < newFor {
			recent++
		}
	}
	return recent >= MaxNameChanges
}

// isNew reports whether the certificate was first asked for a short time ago, so that the CA
// still counts it.
func (c ExistingCertificate) isNew(now time.Time) bool {
	return !c.Gone && !c.Created.IsZero() && now.Sub(c.Created) < newFor
}

// zoneGone reports whether the zones allow none of its names any more.
func (c ExistingCertificate) zoneGone(zones []string) bool {
	return !slices.ContainsFunc(normalized(slices.Concat(c.DNSNames, c.Issued)), func(name string) bool {
		_, allowed := longestMatchingZone(name, zones)
		return allowed
	})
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
// one of them is more likely, see renewable. So these get some more time, and first a try
// without the new ones, also if the operator learns only now that time runs out.
func (in PlanInput) keptNames(cert CertificateRequest, have ExistingCertificate, zones []string, routed routedNames, waiting []string) []string {
	inUse, asksFor, latest := have.inUse(), have.names(), have.latest()
	givenUp := have.runsOut(in.Now, 3) || len(waiting) == 0 && have.runsOut(in.Now, 2)
	if used, fresh := have.split(asksFor); len(used) > 0 && len(fresh) > 0 {
		givenUp = false
	}
	mayLose := in.DiscoveryComplete && have.mayLoseNames(slices.Concat(cert.DNSNames, waiting), in.Now)

	var kept, older, unrouted []string
	for _, name := range inUse {
		// Its wildcard can replace it. Until that is in use, the name keeps a place for it, see
		// leaveOutImplied. But one that is on the newest certificate has its own place.
		wildcard := wildcardFor(name)
		notYet := !slices.Contains(inUse, wildcard)
		replaced := notYet && slices.Contains(cert.DNSNames, wildcard) && slices.Contains(latest, wildcard)
		if replaced || slices.Contains(cert.DNSNames, name) {
			continue
		}
		if givenUp && (!have.trying(in.Now) || !slices.Contains(asksFor, name)) {
			continue
		}
		if _, allowed := longestMatchingZone(name, zones); !allowed {
			continue
		}
		asked := slices.Contains(asksFor, name) || notYet && slices.Contains(asksFor, wildcard)
		if routed.need(name, cert.DNSNames) || notYet && routed.anyOf(name, []string{wildcard}) {
			// Its route may have been gone for a moment. If the certificate has been renewed
			// without it since then, it is too late.
			if slices.Contains(latest, name) {
				kept = append(kept, name)
			} else if asked {
				older = append(older, name)
			}
		} else if asked && !mayLose {
			unrouted = append(unrouted, name)
		}
	}

	// When there is not enough room, a new name has to wait until one of them leaves, unless
	// nobody can use the certificate any more. Of these, the routed ones matter more, and most
	// of all those on the newest certificate, because Key Vault gets that in a moment.
	first := 0
	for _, name := range cert.DNSNames {
		if slices.Contains(latest, name) || have.over(in.Now) {
			first++
		}
	}
	kept = slices.Concat(kept, older, unrouted)
	kept = kept[:min(len(kept), max(0, MaxDNSNamesPerCertificate-first))]
	slices.Sort(kept)
	return kept
}

// hold leaves the names of a certificate as they are while the CA works on them, or if they have
// changed too often. It returns the planned ones that have to wait, and why. What the zones no
// longer allow leaves all the same. So does a name that is not planned any more, if the CA does
// not issue the certificate and this name may be the reason.
func (in PlanInput) hold(cert *CertificateRequest, have ExistingCertificate, zones []string) (waiting []string, why SkipReason) {
	ordering := have.ordering(in.Now)
	switch {
	case have.changesTooOften(in.Now), ordering && have.changedOften(in.Now):
		why = ReasonChangesTooOften
	case ordering:
		why = ReasonOrdering
	default:
		return nil, ""
	}
	asksFor := slices.DeleteFunc(have.names(), func(name string) bool {
		_, allowed := longestMatchingZone(name, zones)
		return !allowed
	})
	wants := cert.AllNames()
	if len(have.DNSNames) == 0 || len(asksFor) == 0 || slices.Equal(wants, asksFor) {
		return nil, ""
	}

	if !ordering && (have.Failed || have.RenewalFailed || have.stuck(in.Now)) {
		asksFor = slices.DeleteFunc(asksFor, func(name string) bool { return !slices.Contains(wants, name) })
		if len(asksFor) == 0 {
			return nil, "" // It was never issued, and a certificate needs a name.
		}
	}

	// A name in use can have left while its route was gone for a moment. The listener needs it, so
	// it comes back at once. That is one new order for each name at most: none leaves meanwhile.
	inUse := have.inUse()
	returns := func(name string) bool {
		together := func(other string) bool { return wildcardFor(other) == name }
		return slices.Contains(inUse, name) && !GoodFor(asksFor, name) && !slices.ContainsFunc(asksFor, together)
	}
	// The order starts again with it. So if the certificate runs out, the new names that may be the
	// reason leave in the same change, see renewable. Otherwise one name after the other could come
	// back and keep them on it.
	if have.runsOut(in.Now, 2) && slices.ContainsFunc(wants, returns) {
		asksFor = slices.DeleteFunc(asksFor, func(name string) bool {
			return !slices.Contains(wants, name) && !slices.Contains(inUse, name)
		})
	}
	for _, name := range wants {
		if len(asksFor) < MaxDNSNamesPerCertificate && returns(name) {
			asksFor = append(asksFor, name)
		}
	}

	planned := cert.DNSNames
	cert.DNSNames, cert.KeptNames, cert.Implied = []string{}, nil, nil
	for _, name := range planned {
		switch {
		case slices.Contains(asksFor, name):
			cert.DNSNames = append(cert.DNSNames, name)
		case GoodFor(asksFor, name):
			cert.DNSNames = append(cert.DNSNames, name)
			cert.Implied = append(cert.Implied, name)
		default:
			waiting = append(waiting, name)
		}
	}
	for _, name := range asksFor {
		if !slices.Contains(cert.DNSNames, name) {
			cert.KeptNames = append(cert.KeptNames, name)
		}
	}
	slices.Sort(cert.KeptNames)
	return waiting, why
}

// findOrphans lists the existing certificates that are not planned any more.
func (in PlanInput) findOrphans(certs []CertificateRequest, zones []string, routed routedNames) []Orphan {
	planned := make(map[string][]string, len(certs))
	for _, cert := range certs {
		planned[cert.Name] = cert.DNSNames
	}

	// The names that are planned for a certificate, if the one in Key Vault is good for them.
	served := map[string]struct{}{}
	for _, have := range in.Existing {
		issued := normalized(have.Issued)
		for _, name := range planned[have.Name] {
			if GoodFor(issued, name) {
				served[name] = struct{}{}
			}
		}
	}

	var orphans []Orphan
	for _, have := range in.Existing {
		if _, ok := planned[have.Name]; ok || have.Gone {
			continue
		}
		orphan := Orphan{Name: have.Name, Removable: true, ZoneGone: have.zoneGone(zones)}
		for _, name := range normalized(append(slices.Clone(have.DNSNames), have.Issued...)) {
			for planned := range routed[name] {
				if _, ok := served[planned]; !ok {
					orphan.Removable = false
				}
			}
		}
		if have.isNew(in.Now) && !orphan.ZoneGone {
			orphan.OnlyNew, orphan.Removable = orphan.Removable, false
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
