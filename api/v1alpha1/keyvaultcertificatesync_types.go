package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// KeyVaultCertificateSyncSpec describes one certificate to keep in Key Vault.
type KeyVaultCertificateSyncSpec struct {
	// Source selects the certificate to sync.
	// +required
	Source CertificateSourceSpec `json:"source"`

	// KeyVault identifies the destination vault and certificate object.
	// +required
	KeyVault KeyVaultSpec `json:"keyVault"`

	// SyncPolicy tunes resync cadence and archive format.
	// +optional
	SyncPolicy *SyncPolicySpec `json:"syncPolicy,omitempty"`
}

// The API server takes "z" for "Z" in a time, and Go does not. One sync with such a time
// would keep the operator from reading any of them. A rule that looks at a time makes
// the API server read it the way Go does.

// KeyVaultCertificateSyncStatus reports the observed state of one sync.
// +kubebuilder:validation:XValidation:rule="(!has(self.notAfter) || size(string(self.notAfter)) > 0) && (!has(self.lastSyncTime) || size(string(self.lastSyncTime)) > 0) && (!has(self.conditions) || self.conditions.all(c, size(string(c.lastTransitionTime)) > 0))",message="a time has to look like 2006-01-02T15:04:05Z"
type KeyVaultCertificateSyncStatus struct {
	// Conditions holds Ready and Synced.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// ObservedGeneration is the .metadata.generation this status was computed from.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// CertificateName is the Key Vault object name actually used, whether taken
	// from the spec or derived.
	// +optional
	CertificateName string `json:"certificateName,omitempty"`

	// SecretIdentifier is the *versionless* Key Vault secret URI to configure on
	// the Application Gateway listener.
	//
	// It is versionless on purpose. Application Gateway polls this URI roughly
	// every four hours and rotates to any newer version it finds; a versioned URI
	// pins the listener to one version and silently disables that rotation.
	// +optional
	SecretIdentifier string `json:"secretIdentifier,omitempty"`

	// VaultCertificateVersion is the version that Key Vault had after the last sync.
	// +optional
	VaultCertificateVersion string `json:"vaultCertificateVersion,omitempty"`

	// LastSyncedThumbprint is the SHA-1 of the leaf, matching Key Vault's x5t.
	// +optional
	LastSyncedThumbprint string `json:"lastSyncedThumbprint,omitempty"`

	// ChainDigest covers the leaf and its full chain. The thumbprint alone
	// cannot detect a CA rotating its intermediates, which leaves the leaf
	// byte-identical while the stored chain goes stale.
	// +optional
	ChainDigest string `json:"chainDigest,omitempty"`

	// NotAfter is the leaf's expiry.
	// +optional
	NotAfter *metav1.Time `json:"notAfter,omitempty"`

	// DNSNames are the subject alternative names on the synced certificate.
	// +optional
	// +kubebuilder:validation:MaxItems=100
	DNSNames []string `json:"dnsNames,omitempty"`

	// LastSyncTime is when the sync last completed successfully.
	// +optional
	LastSyncTime *metav1.Time `json:"lastSyncTime,omitempty"`
}

// A sync would wait for ever for a Secret that cannot exist, so a new one is refused. One
// that is there already has to stay valid. The API server drops the status of a new
// resource before it applies the rules, and adds the default to every one that it reads.
// So only a new one has none.

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=kvcs,categories=certsync
// +kubebuilder:printcolumn:name="Vault Certificate",type=string,JSONPath=`.status.certificateName`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Not After",type=string,JSONPath=`.status.notAfter`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`

// KeyVaultCertificateSync keeps one Kubernetes TLS Secret mirrored into one
// Azure Key Vault certificate, so an Application Gateway listener can serve it.
//
// Deleting this resource does not delete the Key Vault certificate. Application
// Gateway may still be serving it, and removing it would disable the listener.
// +kubebuilder:validation:XValidation:rule="has(self.status) || (size(self.spec.source.secretRef.name) <= 253 && self.spec.source.secretRef.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$'))",message="spec.source.secretRef.name: no Secret can have this name"
type KeyVaultCertificateSync struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec KeyVaultCertificateSyncSpec `json:"spec"`
	// +optional
	// +kubebuilder:default={}
	Status KeyVaultCertificateSyncStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// KeyVaultCertificateSyncList contains a list of KeyVaultCertificateSync.
type KeyVaultCertificateSyncList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []KeyVaultCertificateSync `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &KeyVaultCertificateSync{}, &KeyVaultCertificateSyncList{})
		return nil
	})
}
