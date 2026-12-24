package app

import (
	"context"
	"fmt"
	"slices"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// PolicySpec is the discovery configuration, mirroring the CRD spec but free of
// Kubernetes types.
type PolicySpec struct {
	// Name and CertificateNamespace say which certificates belong to the policy.
	Name                 string
	CertificateNamespace string
	// Zones is the required allowlist of DNS zones issuance may happen inside.
	Zones []string
	// MaxCertificates caps the plan; zero means unlimited.
	MaxCertificates int
	// Required are the names of the certificates that the last pass planned.
	Required []string
	// SourceMissing means that the policy requires a source of hostnames which
	// the operator cannot read, so the discovered set is incomplete.
	SourceMissing bool
	// Grouping selects how SANs are packed into certificates.
	Grouping domain.Grouping
	// IssueZoneWildcards plans "*.zone" for every zone regardless of discovery.
	IssueZoneWildcards bool
	// VaultURL is the Key Vault the resulting certificates are synced to.
	VaultURL string
}

// SecretSuffix follows the name of a certificate in the name of its Secret.
const SecretSuffix = "-tls"

// DesiredCertificate is one certificate the cluster should have, together with
// everything the controller needs to create it and everything an operator needs
// to wire up an Application Gateway listener.
type DesiredCertificate struct {
	domain.CertificateRequest

	// SecretName is the Kubernetes Secret cert-manager will write.
	SecretName string
	// SecretIdentifier is the versionless Key Vault URI for the listener.
	SecretIdentifier string
}

// DesiredState is the full result of a discovery pass.
type DesiredState struct {
	Certificates []DesiredCertificate
	// Skipped are the first of the hostnames that SkipCounts counts.
	Skipped         []domain.SkippedHost
	SkipCounts      domain.SkipCounts
	DiscoveredHosts []string
	// TooLarge are the routes of which some hostnames are not in DiscoveredHosts.
	TooLarge []string
	// Orphans are certificates the policy generated and does not need any more.
	Orphans []domain.Orphan
}

// Planner turns the hostnames routed by the cluster into the certificates that
// must exist. It is the only place discovery logic lives.
type Planner struct {
	Hosts     HostSource
	Inventory CertificateInventory
	Clock     Clock
}

// NewPlanner wires a Planner.
func NewPlanner(hosts HostSource, inventory CertificateInventory, clock Clock) *Planner {
	return &Planner{Hosts: hosts, Inventory: inventory, Clock: clock}
}

// Plan discovers hostnames and derives the desired certificate set.
//
// The guards live in domain.BuildPlan: a required zone allowlist, a Public
// Suffix List check, and a certificate cap. They exist because discovery-driven
// ACME issuance is the one part of this operator that a third party can trigger
// -- anyone able to create an Ingress would otherwise be able to spend the
// cluster's Let's Encrypt rate limit for a registered domain.
func (p *Planner) Plan(ctx context.Context, spec PolicySpec) (DesiredState, error) {
	hosts, tooLarge, err := p.Hosts.Hosts(ctx)
	if err != nil {
		return DesiredState{}, fmt.Errorf("discovering hostnames: %w", err)
	}

	// What exists already decides how certificates are called, which of them and of
	// their names come first at a limit, and which names stay although nothing
	// routes them.
	existing, others, err := p.Inventory.Existing(ctx, spec.CertificateNamespace, spec.Name)
	if err != nil {
		return DesiredState{}, err
	}
	for i := range existing {
		existing[i].Required = slices.Contains(spec.Required, existing[i].Name)
	}

	plan, err := domain.BuildPlan(domain.PlanInput{
		Hosts:              hosts,
		Zones:              spec.Zones,
		MaxCertificates:    spec.MaxCertificates,
		Existing:           existing,
		Others:             others,
		Now:                p.Clock.Now(),
		DiscoveryComplete:  !spec.SourceMissing && len(tooLarge) == 0 && len(hosts) > 0,
		Grouping:           spec.Grouping,
		IssueZoneWildcards: spec.IssueZoneWildcards,
	})
	if err != nil {
		return DesiredState{}, err
	}

	state := DesiredState{
		Skipped:         plan.Skipped,
		SkipCounts:      plan.SkipCounts,
		DiscoveredHosts: hosts,
		TooLarge:        tooLarge,
		Orphans:         plan.Orphans,
		Certificates:    make([]DesiredCertificate, 0, len(plan.Certificates)),
	}
	for _, cert := range plan.Certificates {
		ref := VaultRef{VaultURL: spec.VaultURL, CertificateName: cert.Name}
		state.Certificates = append(state.Certificates, DesiredCertificate{
			CertificateRequest: cert,
			SecretName:         cert.Name + SecretSuffix,
			SecretIdentifier:   ref.SecretIdentifier(),
		})
	}
	return state, nil
}
