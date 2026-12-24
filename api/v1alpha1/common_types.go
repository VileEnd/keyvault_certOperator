package v1alpha1

// Condition types shared by both kinds.
const (
	// ConditionReady summarises whether the resource is doing its job.
	ConditionReady = "Ready"
	// ConditionSynced reports whether Key Vault holds the desired certificate.
	ConditionSynced = "Synced"
	// ConditionDiscovered reports whether a discovery pass completed.
	ConditionDiscovered = "Discovered"
	// ConditionCertManagerAvailable reports whether cert-manager's Certificate
	// CRD is installed. Its absence degrades the policy controller loudly rather
	// than failing it: the required certificates are still reported.
	ConditionCertManagerAvailable = "CertManagerAvailable"
	// ConditionCertificatesReady reports whether every certificate a policy looks
	// after is issued and in Key Vault. Ready does not wait for that, because
	// issuing can take long and Flux holds back what depends on the policy.
	ConditionCertificatesReady = "CertificatesReady"
)

// PKCS12Profile selects the algorithm set used to build the PFX sent to Key Vault.
//
// This is a compatibility knob, not a security one. Key Vault discards the
// password and re-encodes the certificate on import, so the archive exists only
// in memory for the duration of one call and Application Gateway ultimately
// reads Key Vault's own output.
// +kubebuilder:validation:Enum=legacy;passwordless;modern
type PKCS12Profile string

const (
	// PKCS12Legacy uses 3DES with SHA-1, the profile Azure's Application Gateway
	// troubleshooting guidance asks for by name. This is the default because
	// some Azure services cannot parse AES-256-CBC archives.
	PKCS12Legacy PKCS12Profile = "legacy"
	// PKCS12Passwordless produces an unencrypted archive; Key Vault's import API
	// documents the password as optional.
	PKCS12Passwordless PKCS12Profile = "passwordless"
	// PKCS12Modern uses PBES2 with AES-256-CBC. Verify against a real
	// Application Gateway before adopting it.
	PKCS12Modern PKCS12Profile = "modern"
)

// LocalSecretReference names a Secret in the same namespace as the referring
// resource. Cross-namespace references are deliberately not offered: they would
// let a resource in one namespace read TLS private keys from another.
type LocalSecretReference struct {
	// Name is the Secret's name. It must be of type kubernetes.io/tls.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf || (size(self) <= 253 && self.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$'))",message="no Secret can have this name"
	Name string `json:"name"`
}

// CertificateSourceSpec selects where the certificate is read from.
type CertificateSourceSpec struct {
	// SecretRef names the kubernetes.io/tls Secret holding tls.crt and tls.key.
	// +required
	SecretRef LocalSecretReference `json:"secretRef"`
}

// KeyVaultSpec identifies the target vault and certificate object.
// +kubebuilder:validation:XValidation:rule="has(self.name) != has(self.vaultURL)",message="exactly one of name or vaultURL must be set"
type KeyVaultSpec struct {
	// Name is the Key Vault's short name, resolved against Cloud. It is also right
	// for a vault with a private endpoint, which only changes DNS. Mutually
	// exclusive with VaultURL.
	// +optional
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=24
	Name string `json:"name,omitempty"`

	// VaultURL is the vault's full base URL, such as
	// https://my-vault.vault.azure.net. It names the vault and its cloud at once.
	// Mutually exclusive with Name.
	// +optional
	// +kubebuilder:validation:Pattern=`^https://.+$`
	VaultURL string `json:"vaultURL,omitempty"`

	// Cloud selects the Azure environment when Name is used.
	//
	// Left unset it follows the operator's --azure-cloud, which is the cloud
	// the operator's own identity lives in and is almost always the right
	// answer. It is deliberately not defaulted by the API server: a default
	// materialised into every stored object would silently override that flag,
	// so a sovereign-cloud deployment would have to repeat the cloud on every
	// resource to work at all.
	// +optional
	// +kubebuilder:validation:Enum=AzurePublicCloud;AzureUSGovernmentCloud;AzureChinaCloud
	Cloud string `json:"cloud,omitempty"`

	// CertificateName is the Key Vault object name. Defaults to a value derived
	// from the certificate's subject alternative names.
	//
	// The derivation replaces dots with hyphens, which is not reversible: both
	// "foo.example.com" and "foo-example.com" derive "foo-example-com". Set this
	// explicitly when that matters -- an Application Gateway listener references
	// the name, so a silent change would be an outage.
	// +optional
	// +kubebuilder:validation:Pattern=`^[a-zA-Z][a-zA-Z0-9-]{0,126}$`
	CertificateName string `json:"certificateName,omitempty"`
}

// SyncPolicySpec tunes how a certificate is pushed to Key Vault.
type SyncPolicySpec struct {
	// ResyncInterval is how often to re-check Key Vault even without a change in
	// the cluster, catching drift applied out of band. Defaults to one hour, and
	// is never shorter than one minute.
	//
	// It is written like "30m" or "1h30m"; there is no unit for days. A value that
	// cannot be read counts as one hour and is reported in an event.
	// +optional
	// +kubebuilder:default="1h"
	ResyncInterval string `json:"resyncInterval,omitempty"`

	// PKCS12Profile selects the archive format sent to Key Vault.
	// +optional
	// +kubebuilder:default=legacy
	PKCS12Profile PKCS12Profile `json:"pkcs12Profile,omitempty"`
}
