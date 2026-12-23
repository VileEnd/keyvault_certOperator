// Package domain holds the pure core of the operator: certificate parsing and
// validation, wildcard planning, Key Vault naming, and the import decision.
//
// Nothing in this package may import Kubernetes or Azure libraries. Everything
// here is deterministic and unit-testable without a cluster or a cloud account.
package domain

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalidSource means the Secret cannot be synced as it is. It is terminal:
	// only a change to the Secret or the sync resource helps, and that starts the next
	// attempt.
	ErrInvalidSource = errors.New("invalid source Secret")
	// ErrNoCertificates means the certificate PEM contained no CERTIFICATE blocks.
	ErrNoCertificates = fmt.Errorf("%w: no certificates found in PEM data", ErrInvalidSource)
	// ErrNoPrivateKey means the key PEM contained no parsable private key.
	ErrNoPrivateKey = fmt.Errorf("%w: no private key found in PEM data", ErrInvalidSource)
	// ErrUnsupportedKey means the private key is of a type Key Vault does not take.
	ErrUnsupportedKey = fmt.Errorf("%w: unsupported private key type", ErrInvalidSource)
	// ErrKeyMismatch means no supplied certificate matches the private key.
	ErrKeyMismatch = fmt.Errorf("%w: private key does not match any supplied certificate", ErrInvalidSource)
	// ErrExpired means the leaf certificate is past its NotAfter. Key Vault
	// rejects expired certificates on import, so we fail early with a clear error.
	ErrExpired = errors.New("certificate has expired")
	// ErrNotYetValid means the leaf certificate's NotBefore is in the future.
	ErrNotYetValid = errors.New("certificate is not yet valid")
	// ErrNoDNSNames means the leaf carries no DNS subject alternative names.
	ErrNoDNSNames = fmt.Errorf("%w: certificate has no DNS subject alternative names", ErrInvalidSource)
	// ErrInvalidVaultName means a Key Vault object name is not acceptable to Azure.
	ErrInvalidVaultName = errors.New("invalid Key Vault certificate name")
	// ErrInvalidHost means a hostname could not be parsed.
	ErrInvalidHost = errors.New("invalid hostname")
	// ErrInvalidZone means a configured zone is unusable as an issuance boundary.
	ErrInvalidZone = errors.New("invalid zone")
	// ErrInvalidPKCS12Profile means the requested PKCS#12 profile is unknown.
	// It had been reported as ErrInvalidVaultName, which put "invalid Key Vault
	// certificate name" in front of an operator whose name was perfectly fine.
	ErrInvalidPKCS12Profile = errors.New("invalid PKCS#12 profile")
	// ErrVaultNotAllowed means the resource named a vault outside the operator's
	// allowlist. It is terminal: no amount of retrying makes a vault permitted.
	ErrVaultNotAllowed = errors.New("key vault is not in the operator's allowlist")
	// ErrNamespaceNotWatched means that a resource needs a namespace which the
	// operator was told not to look at. It is terminal: only another setting
	// changes that.
	ErrNamespaceNotWatched = errors.New("the operator is not set up for this namespace")
	// ErrVaultConflict means Key Vault answered an import with 409 Conflict: the
	// name is soft-deleted, a key or secret uses it, or another operation on it is
	// still running. A read reports a soft-deleted certificate as absent, so the
	// import is attempted, and refused, on every pass.
	ErrVaultConflict = errors.New("key vault refused the import (409)")
	// ErrForeignObject means the cluster already has an object with the name a
	// policy needs, and that it is somebody else's. It is terminal: retrying does
	// not change whose it is.
	ErrForeignObject = errors.New("the policy did not create this object")
	// ErrVaultCertificateNotOwned means the Key Vault certificate a sync wants to
	// write belongs to something else. It is terminal: retrying cannot change
	// who owns a name.
	ErrVaultCertificateNotOwned = errors.New("the key vault certificate belongs to something else")
)
