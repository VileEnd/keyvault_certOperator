package domain

import (
	"bytes"
	"fmt"
	"time"
)

// Action is what the sync should do with a certificate.
type Action string

const (
	// ActionNone means Key Vault already holds this exact certificate.
	ActionNone Action = "None"
	// ActionImport means the certificate must be imported.
	ActionImport Action = "Import"
)

// Decision reasons, stable enough to assert on in tests and surface in status.
const (
	ReasonAbsentInVault = "AbsentInVault"
	ReasonLeafChanged   = "LeafChanged"
	ReasonChainChanged  = "ChainChanged"
	ReasonUpToDate      = "UpToDate"
)

// Warning reasons, for situations that are visible but not failures of the
// sync itself.
const (
	// ReasonExpiryRegression means the cluster holds an older certificate than
	// Key Vault does.
	ReasonExpiryRegression = "ExpiryRegression"
	// ReasonDisabledInVault means Key Vault holds the right certificate but it
	// is disabled, so Application Gateway cannot serve it. It is the only one
	// that keeps a sync from being ready.
	ReasonDisabledInVault = "DisabledInVault"
	// ReasonReplacedDisabledVersion means the version that an import replaced was
	// disabled. The new one is enabled.
	ReasonReplacedDisabledVersion = "ReplacedDisabledVersion"
	// ReasonIncompleteChain means the certificate that signed the leaf is not in
	// tls.crt.
	ReasonIncompleteChain = "IncompleteChain"
	// ReasonReplacedInVault means somebody else replaced the certificate since the
	// last sync, although its tags name the same Secret.
	ReasonReplacedInVault = "ReplacedInVault"
	// ReasonOwnedByAnotherSource means the certificate matches, so nothing has to
	// be written, but it belongs to another Secret and may not be replaced.
	ReasonOwnedByAnotherSource = "OwnedByAnotherSource"
)

// Warning is something a person should hear about although the sync worked.
type Warning struct {
	// Reason names the situation, so callers can tell warnings apart rather than
	// pattern-matching on the message.
	Reason string
	// Message says what is wrong and what to do about it.
	Message string
}

// VaultSnapshot is the cheap view of what Key Vault currently holds, obtained
// with a single GetCertificate. ChainDigest comes from the tag we stamp on
// import; reading the stored chain itself would require secrets/getSecret.
type VaultSnapshot struct {
	Exists      bool
	Thumbprint  []byte
	ChainDigest string
	Enabled     bool
	NotAfter    time.Time
	// Version is the one that is in use, which is the newest.
	Version string
	// ManagedSource is the "namespace/name" of the Secret this operator last
	// imported the certificate from, read back from the tags stamped on import.
	// Empty means the certificate carries no such tags: it was uploaded by
	// something else.
	ManagedSource string
}

// Decision is the outcome of comparing desired state against Key Vault.
type Decision struct {
	Action Action
	Reason string
	// Warnings are situations worth surfacing separately from the action.
	Warnings []Warning
}

// Decide reports whether the desired bundle must be imported into Key Vault.
//
// This check is mandatory rather than an optimisation. ImportCertificate is not
// idempotent: every call mints a new, permanent version. Versions cannot be
// deleted, a certificate with more than 500 of them can no longer be backed up,
// the import throttle is 300 per 10 seconds, and each new version is a candidate
// for an Application Gateway certificate rotation within four hours. Re-importing
// an unchanged certificate is therefore actively harmful, not merely wasteful.
func Decide(desired *Bundle, snap VaultSnapshot, now time.Time) (Decision, error) {
	if desired == nil {
		return Decision{}, ErrNoCertificates
	}
	if err := desired.Validate(now); err != nil {
		return Decision{}, err
	}

	decision := Decision{Action: ActionImport}
	switch {
	case !snap.Exists:
		decision.Reason = ReasonAbsentInVault
	case !bytes.Equal(snap.Thumbprint, desired.Thumbprint()):
		decision.Reason = ReasonLeafChanged
	case snap.ChainDigest != desired.ChainDigest():
		// The leaf can be byte-identical while the issuing chain has moved on,
		// which is exactly what happens when the CA rotates intermediates. Key
		// Vault's X509Thumbprint covers the leaf only, so the chain is compared
		// separately.
		decision.Reason = ReasonChainChanged
	default:
		decision = Decision{Action: ActionNone, Reason: ReasonUpToDate}
	}
	decision.Warnings = warnings(decision.Action, desired, snap)
	return decision, nil
}

func warnings(action Action, desired *Bundle, snap VaultSnapshot) []Warning {
	var found []Warning
	// A regression in expiry means the cluster now holds an older certificate
	// than Key Vault. The cluster is the source of truth so we still import,
	// but this is nearly always a mistake and deserves to be visible.
	if !snap.NotAfter.IsZero() && desired.NotAfter().Before(snap.NotAfter) {
		found = append(found, Warning{ReasonExpiryRegression, fmt.Sprintf(
			"source certificate expires %s, earlier than the one already in Key Vault (%s)",
			desired.NotAfter().Format(time.RFC3339), snap.NotAfter.Format(time.RFC3339))})
	}

	// A disabled certificate is the one state where "Key Vault already holds
	// this exact certificate" and "the listener is serving it" come apart:
	// Application Gateway cannot read a disabled version, so the site is down
	// while every thumbprint matches.
	//
	// Reported rather than repaired. Re-importing would mint a new, enabled
	// version and quietly undo a deliberate act on a security-sensitive object
	// -- and if whatever disabled it does so again, once per reconcile forever.
	// A renewal is imported all the same, and a new version is always enabled.
	if snap.Exists && !snap.Enabled {
		if action == ActionNone {
			found = append(found, Warning{ReasonDisabledInVault,
				"the certificate in Key Vault is disabled, so Application Gateway cannot serve it; " +
					"re-enable it (az keyvault certificate set-attributes --enabled true). " +
					"Do not delete it: the name would stay blocked. " +
					"The next renewal is imported as a new, enabled version"})
		} else {
			found = append(found, Warning{ReasonReplacedDisabledVersion,
				"the version in Key Vault was disabled. This import replaced it with a new, enabled one, " +
					"so Application Gateway can serve the certificate again. " +
					"If it was disabled on purpose, disable the new version as well"})
		}
	}

	// Imported all the same: the missing one can be a root, which clients have.
	if desired.lacksIssuer() {
		found = append(found, Warning{ReasonIncompleteChain, fmt.Sprintf(
			"the issuer %q is not in tls.crt, so clients that do not know it refuse the connection. "+
				"If it is an intermediate, add its certificate there", desired.Leaf.Issuer)})
	}
	return found
}
