package app_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

type fakeHosts struct {
	hosts    []string
	tooLarge []string
	err      error
}

func (f *fakeHosts) Hosts(context.Context) (hosts, tooLarge []string, err error) {
	return f.hosts, f.tooLarge, f.err
}

// fakeInventory holds certificates by "namespace/policy".
type fakeInventory map[string][]domain.ExistingCertificate

func (f fakeInventory) Existing(_ context.Context, namespace, policy string) (own, others []domain.ExistingCertificate, err error) {
	for key, certs := range f {
		if key == namespace+"/"+policy {
			own = certs
		} else {
			others = append(others, certs...)
		}
	}
	return own, others, nil
}

var planTime = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func newPlanner(hosts *fakeHosts) *app.Planner {
	return app.NewPlanner(hosts, fakeInventory{}, fixedClock{planTime})
}

func TestPlanBuildsCertificates(t *testing.T) {
	t.Parallel()
	planner := newPlanner(&fakeHosts{hosts: []string{
		"api.x.com", "web.x.com", "x.com", "a.sub.x.com", "nope.evil.com",
	}})

	state, err := planner.Plan(t.Context(), app.PolicySpec{
		Zones:    []string{"x.com"},
		VaultURL: "https://my-vault.vault.azure.net",
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	if len(state.Certificates) != 1 {
		t.Fatalf("certificates = %d, want 1", len(state.Certificates))
	}
	cert := state.Certificates[0]

	// Many hostnames collapse onto a single SAN certificate per zone, which is
	// what keeps the Application Gateway listener and certificate counts far
	// below the hard limit of 100.
	wantNames := []string{"*.sub.x.com", "*.x.com", "x.com"}
	if !reflect.DeepEqual(cert.DNSNames, wantNames) {
		t.Errorf("SANs = %v, want %v", cert.DNSNames, wantNames)
	}
	if cert.Name != "wildcard-x-com" {
		t.Errorf("name = %q, want wildcard-x-com", cert.Name)
	}
	if cert.SecretName != "wildcard-x-com-tls" {
		t.Errorf("secret name = %q", cert.SecretName)
	}
	if cert.SecretIdentifier != "https://my-vault.vault.azure.net/secrets/wildcard-x-com" {
		t.Errorf("secret identifier = %q", cert.SecretIdentifier)
	}

	// Hosts outside the allowlist are reported, never silently dropped.
	if len(state.Skipped) != 1 || state.Skipped[0].Host != "nope.evil.com" {
		t.Errorf("skipped = %+v, want nope.evil.com", state.Skipped)
	}
}

// A name whose route is gone stays on its certificate until the renewal. That
// needs the right certificates, the right time, and a discovery that can be
// believed: finding nothing at all looks the same as a selector with a typo.
func TestPlanKeepsNamesUntilTheRenewal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		hosts         []string
		sourceMissing bool
		tooLarge      []string
		renewal       time.Duration
		policy        string
		kept          bool
	}{
		{"long before the renewal", []string{"app.x.com"}, false, nil, 48 * time.Hour, "public", true},
		{"at the renewal", []string{"app.x.com"}, false, nil, 0, "public", false},
		{"at the renewal, but a source is missing", []string{"app.x.com"}, true, nil, 0, "public", true},
		{"at the renewal, but a route is too large", []string{"app.x.com"}, false, []string{"Ingress a/b"}, 0, "public", true},
		{"at the renewal, but no hostname was found", nil, false, nil, 0, "public", true},
		{"on another policy's certificate", []string{"app.x.com"}, false, nil, 48 * time.Hour, "other", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			names := []string{"*.gone.x.com", "*.x.com"}
			planner := app.NewPlanner(&fakeHosts{hosts: tc.hosts, tooLarge: tc.tooLarge}, fakeInventory{"certs/public": {{
				Name: "wildcard-x-com", DNSNames: names, Issued: names, RenewalTime: planTime.Add(tc.renewal),
			}}}, fixedClock{planTime})

			state, err := planner.Plan(t.Context(), app.PolicySpec{
				Name: tc.policy, CertificateNamespace: "certs", Zones: []string{"x.com"},
				SourceMissing: tc.sourceMissing, IssueZoneWildcards: true,
				VaultURL: "https://my-vault.vault.azure.net",
			})
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			if got := slices.Contains(state.Certificates[0].AllNames(), "*.gone.x.com"); got != tc.kept {
				t.Errorf("names = %v, want *.gone.x.com kept: %v", state.Certificates[0].AllNames(), tc.kept)
			}
		})
	}
}

// "foo.example.com" and "foo-example.com" lead to the same name. A listener may still use
// the one that another policy has made.
func TestPlanLeavesOtherPoliciesTheirNames(t *testing.T) {
	t.Parallel()
	theirs := domain.ExistingCertificate{Name: "wildcard-foo-example-com", InSecret: []string{"*.foo.example.com"}, Gone: true}
	planner := app.NewPlanner(&fakeHosts{hosts: []string{"app.foo-example.com"}},
		fakeInventory{"certs/other": {theirs}}, fixedClock{planTime})
	state, err := planner.Plan(t.Context(), app.PolicySpec{
		Name: "public", CertificateNamespace: "certs", Zones: []string{"foo-example.com"},
		VaultURL: "https://my-vault.vault.azure.net",
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(state.Certificates) != 1 || state.Certificates[0].Name == theirs.Name {
		t.Errorf("certificates = %+v, want one with another name than %s", state.Certificates, theirs.Name)
	}
}

// At the limit, the certificates that people were told to use come first. An orphan
// that is needed again has to wait.
func TestPlanPutsTheCertificatesOfTheLastPassFirst(t *testing.T) {
	t.Parallel()
	a := domain.ExistingCertificate{Name: "wildcard-a-com", DNSNames: []string{"*.a.com"}, Issued: []string{"*.a.com"}}
	b := domain.ExistingCertificate{Name: "wildcard-b-com", DNSNames: []string{"*.b.com"}, Issued: []string{"*.b.com"}}
	deleted := domain.ExistingCertificate{Name: b.Name, InSecret: b.Issued, Gone: true}

	for _, tc := range []struct {
		existing []domain.ExistingCertificate
		required string
	}{
		{[]domain.ExistingCertificate{a, b}, a.Name},
		{[]domain.ExistingCertificate{a, b}, b.Name},
		{[]domain.ExistingCertificate{a, deleted}, b.Name},
	} {
		planner := app.NewPlanner(&fakeHosts{hosts: []string{"app.a.com", "app.b.com"}}, fakeInventory{"certs/public": tc.existing}, fixedClock{planTime})
		state, err := planner.Plan(t.Context(), app.PolicySpec{
			Name: "public", CertificateNamespace: "certs", Zones: []string{"a.com", "b.com"}, MaxCertificates: 1,
			Required: []string{tc.required}, VaultURL: "https://my-vault.vault.azure.net",
		})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		if len(state.Certificates) != 1 || state.Certificates[0].Name != tc.required {
			t.Errorf("certificates = %+v, want only %s", state.Certificates, tc.required)
		}
	}
}

func TestPlanReportsOrphans(t *testing.T) {
	t.Parallel()
	planner := app.NewPlanner(&fakeHosts{hosts: []string{"app.x.com"}}, fakeInventory{
		"certs/public": {{Name: "wildcard-y-com", DNSNames: []string{"*.y.com"}, Issued: []string{"*.y.com"}}},
	}, fixedClock{planTime})

	state, err := planner.Plan(t.Context(), app.PolicySpec{
		Name: "public", CertificateNamespace: "certs", Zones: []string{"x.com"},
		VaultURL: "https://my-vault.vault.azure.net",
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if want := []domain.Orphan{{Name: "wildcard-y-com", Removable: true, ZoneGone: true}}; !slices.Equal(state.Orphans, want) {
		t.Errorf("orphans = %+v, want %+v", state.Orphans, want)
	}
}

func TestPlanRequiresAZoneAllowlist(t *testing.T) {
	t.Parallel()
	// Without zones there is no boundary on ACME issuance, so this must fail
	// loudly rather than default to allowing everything.
	planner := newPlanner(&fakeHosts{hosts: []string{"a.x.com"}})

	_, err := planner.Plan(t.Context(), app.PolicySpec{VaultURL: "https://my-vault.vault.azure.net"})
	if !errors.Is(err, domain.ErrInvalidZone) {
		t.Errorf("Plan() = %v, want ErrInvalidZone", err)
	}
}

func TestPlanPropagatesDiscoveryErrors(t *testing.T) {
	t.Parallel()
	sentinel := errors.New("list ingresses: forbidden")
	planner := newPlanner(&fakeHosts{err: sentinel})

	_, err := planner.Plan(t.Context(), app.PolicySpec{Zones: []string{"x.com"}})
	if !errors.Is(err, sentinel) {
		t.Errorf("Plan() = %v, want it to wrap %v", err, sentinel)
	}
}
