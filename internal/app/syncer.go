package app

import (
	"context"
	"fmt"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// SyncRequest is one certificate to reconcile into Key Vault.
type SyncRequest struct {
	Source SecretRef
	// Vault is the target. An empty CertificateName is derived from the names on
	// the certificate.
	Vault VaultRef
	// CurrentName is the Key Vault name this source was last synced to, if any. A
	// derived name stays the same while the certificate still leads to it.
	CurrentName string
}

// SyncOutcome describes what happened, in the terms the CRD status reports.
type SyncOutcome struct {
	// Action is whether an import actually took place.
	Action domain.Action
	// Reason explains the action; see the domain.Reason* constants.
	Reason string
	// Warning is non-empty when something deserves attention alongside the
	// action, and WarningReason names which situation it is.
	Warning       string
	WarningReason string

	// CertificateName is the Key Vault object name used, whether it came from
	// the request or was derived from the certificate's SANs.
	CertificateName string

	Thumbprint  string
	ChainDigest string
	NotAfter    time.Time
	DNSNames    []string

	// Version is set only when a new Key Vault version was created.
	Version string
	// SecretIdentifier is the versionless URI for the Application Gateway listener.
	SecretIdentifier string
}

// Syncer reconciles one Kubernetes Secret into one Key Vault certificate.
//
// This is the only place the sync workflow exists. Both the controller that
// users drive directly and the one that generates certificates from discovery
// funnel through here, so the ordering guarantees below hold for every path.
type Syncer struct {
	Source CertificateSource
	Vault  VaultRepository
	Encode Encoder
	Clock  Clock
	// Ownership decides which existing certificates may be imported over. The
	// zero value is the default, domain.OwnershipAdoptUntagged.
	Ownership domain.OwnershipMode
}

// NewSyncer wires a Syncer, defaulting the clock.
func NewSyncer(source CertificateSource, vault VaultRepository, encoder Encoder) *Syncer {
	return &Syncer{Source: source, Vault: vault, Encode: encoder, Clock: RealClock{}}
}

// Sync brings one certificate into Key Vault, importing only when it differs.
//
// The snapshot-then-decide step before any import is load-bearing rather than an
// optimisation: see domain.Decide for what importing an unchanged certificate
// costs.
func (s *Syncer) Sync(ctx context.Context, req SyncRequest) (SyncOutcome, error) {
	bundle, err := s.Source.Load(ctx, req.Source)
	if err != nil {
		return SyncOutcome{}, fmt.Errorf("loading certificate from %s: %w", req.Source, err)
	}

	// The Key Vault name is derived here rather than in the controller so that
	// the certificate is read only once. Derivation is a default only: the CRD
	// exposes the name, because an Application Gateway listener references it
	// and a silent change would be an outage.
	if req.Vault.CertificateName == "" {
		derived, err := domain.ChooseVaultCertificateName(bundle.DNSNames(), req.CurrentName)
		if err != nil {
			return SyncOutcome{}, fmt.Errorf("deriving a Key Vault certificate name for %s: %w", req.Source, err)
		}
		req.Vault.CertificateName = derived
	}
	if err := domain.ValidateVaultCertificateName(req.Vault.CertificateName); err != nil {
		return SyncOutcome{}, err
	}

	snapshot, err := s.Vault.Snapshot(ctx, req.Vault)
	if err != nil {
		return SyncOutcome{}, fmt.Errorf("reading %s from Key Vault: %w", req.Vault.CertificateName, err)
	}

	decision, err := domain.Decide(bundle, snapshot, s.Clock.Now())
	if err != nil {
		return SyncOutcome{}, err
	}

	outcome := SyncOutcome{
		Action:           decision.Action,
		CertificateName:  req.Vault.CertificateName,
		Reason:           decision.Reason,
		Warning:          decision.Warning,
		WarningReason:    decision.WarningReason,
		Thumbprint:       bundle.ThumbprintHex(),
		ChainDigest:      bundle.ChainDigest(),
		NotAfter:         bundle.NotAfter(),
		DNSNames:         bundle.DNSNames(),
		SecretIdentifier: req.Vault.SecretIdentifier(),
	}

	if decision.Action == domain.ActionNone {
		return outcome, nil
	}

	// Checked only now that an import is certain. The name is chosen by whoever
	// wrote the resource, so this is what stops one sync replacing a
	// certificate another one -- or an Application Gateway listener -- relies on.
	if err := domain.CheckOwnership(snapshot, req.Source.String(), s.Ownership); err != nil {
		advice := "choose another certificateName"
		if command := req.Vault.HandOverCommand(req.Source); command != "" {
			advice += ", or let this Secret replace it by running: " + command
		}
		return SyncOutcome{}, fmt.Errorf("refusing to import over %s: %w; %s", req.Vault.CertificateName, err, advice)
	}

	blob, password, err := s.Encode.Encode(bundle)
	if err != nil {
		return SyncOutcome{}, fmt.Errorf("encoding certificate: %w", err)
	}

	result, err := s.Vault.Import(ctx, req.Vault, ImportRequest{
		Blob:        blob,
		Password:    password,
		ContentType: s.Encode.ContentType(),
		Tags:        tagsFor(req, bundle),
	})
	if err != nil {
		return SyncOutcome{}, fmt.Errorf("importing %s into Key Vault: %w", req.Vault.CertificateName, err)
	}

	outcome.Version = result.Version
	return outcome, nil
}

func tagsFor(req SyncRequest, bundle *domain.Bundle) map[string]string {
	return map[string]string{
		TagManagedBy:       TagManagedByValue,
		TagSourceNamespace: req.Source.Namespace,
		TagSourceSecret:    req.Source.Name,
		TagChainDigest:     bundle.ChainDigest(),
		TagNotAfter:        bundle.NotAfter().UTC().Format(time.RFC3339),
		TagSerial:          bundle.SerialHex(),
	}
}
