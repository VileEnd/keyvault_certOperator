package domain

import (
	"cmp"
	"slices"
	"strings"
)

// nameCertificates gives each planned certificate the name of the existing one that
// it continues, and a new name if there is none. Then it sorts them by name.
//
// A listener finds its certificate by name, and only a person can change the
// listener. So a certificate keeps its name whatever is on it, and a name never goes
// to another certificate, not even while its own is not planned.
//
// Three rounds look for the one to continue. Each is over for all planned
// certificates before the next begins:
//
//  1. It says that it is for the same zone or name.
//  2. It has the name that a new one would get, and shares a DNS name.
//  3. It shares a DNS name.
//
// The last two are for certificates of older versions, which do not say what they
// are for, and for a policy with a new grouping or other zones.
func nameCertificates(certs []CertificateRequest, existing []ExistingCertificate, zones []string) {
	// One with a name that the zones no longer allow is not taken over. As an orphan it
	// goes on serving that name.
	free := func(have ExistingCertificate) bool {
		return !slices.ContainsFunc(have.names(), func(name string) bool {
			_, allowed := longestMatchingZone(name, zones)
			return !allowed
		})
	}
	rounds := []func(cert CertificateRequest, have ExistingCertificate) bool{
		func(cert CertificateRequest, have ExistingCertificate) bool { return have.Covers == cert.Covers },
		func(cert CertificateRequest, have ExistingCertificate) bool {
			// Its names are not known if it is not in Key Vault and its Certificate is gone.
			return have.Name == cert.Name && free(have) && (shared(cert, have) > 0 || len(have.names()) == 0)
		},
		func(cert CertificateRequest, have ExistingCertificate) bool {
			return free(have) && shared(cert, have) > 0
		},
	}

	continued := make([]bool, len(certs))
	taken := map[string]bool{}
	for _, continues := range rounds {
		for i, cert := range certs {
			if continued[i] {
				continue
			}
			candidates := slices.DeleteFunc(slices.Clone(existing), func(have ExistingCertificate) bool {
				return taken[have.Name] || !continues(cert, have)
			})
			if len(candidates) == 0 {
				continue
			}
			closest := slices.MinFunc(candidates, func(a, b ExistingCertificate) int {
				return cmp.Or(
					cmp.Compare(standing(a), standing(b)),
					cmp.Compare(shared(cert, b), shared(cert, a)),
					cmp.Compare(len(a.names()), len(b.names())),
					a.Created.Compare(b.Created),
					strings.Compare(a.Name, b.Name),
				)
			})
			certs[i].Name, continued[i], taken[closest.Name] = closest.Name, true, true
		}
	}

	for _, have := range existing {
		taken[have.Name] = true
	}
	for i, cert := range certs {
		if continued[i] {
			continue
		}
		// "foo.example.com" and "foo-example.com" lead to the same name, and to the
		// same place in Key Vault, so the second one gets a digest.
		for seed := cert.Covers; taken[certs[i].Name]; seed += "#" {
			certs[i].Name = DisambiguateVaultName(cert.Name, seed)
		}
		taken[certs[i].Name] = true
	}
	slices.SortFunc(certs, byName)
}

func byName(a, b CertificateRequest) int { return strings.Compare(a.Name, b.Name) }

// standing is lower the more likely it is that a listener uses the certificate.
func standing(have ExistingCertificate) int {
	switch {
	case have.Required:
		return 0
	case have.Name != "":
		return 1
	default:
		return 2 // It does not exist.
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
