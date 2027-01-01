package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// CertificateGrouping selects how discovered hostnames are packed into certificates.
// +kubebuilder:validation:Enum=PerZone;PerWildcard
type CertificateGrouping string

const (
	// GroupingPerZone issues one SAN certificate per zone. This is the default
	// and keeps the Application Gateway listener, site and certificate counts as
	// low as possible -- all three share a hard, non-adjustable ceiling of 100.
	//
	// A new certificate is named after a SAN it carries: "wildcard-<zone>" if the
	// zone's own wildcard is covered, and otherwise the first one. A cluster that
	// routes only "a.b.x.com" needs "*.b.x.com" and gets "wildcard-b-x-com". After
	// that the name stays, whatever is added or removed, because a listener refers
	// to it. Set issueZoneWildcards before the first pass to have it named after
	// the zone in any case.
	GroupingPerZone CertificateGrouping = "PerZone"
	// GroupingPerWildcard issues one certificate per distinct wildcard.
	GroupingPerWildcard CertificateGrouping = "PerWildcard"
)

// OrphanPolicy decides what happens to a certificate that discovery no longer
// requires.
// +kubebuilder:validation:Enum=Retain;Prune
type OrphanPolicy string

const (
	// OrphanRetain leaves orphaned certificates in place and only reports them.
	// This is the default because an Application Gateway listener may still be
	// serving the certificate, which expires once nothing renews and syncs it.
	OrphanRetain OrphanPolicy = "Retain"
	// OrphanPrune deletes the cert-manager Certificate and the sync resource, once
	// Key Vault holds the certificates that are now planned for its hostnames.
	// The Key Vault certificate itself is never deleted under either policy, and as
	// long as the Secret exists, no other certificate of this policy gets the name.
	OrphanPrune OrphanPolicy = "Prune"
)

// IssuerReference points at the cert-manager issuer that performs DNS-01.
//
// The issuer is referenced, never created: it holds ACME account details and
// solver configuration that belong to the cluster operator, not to us.
type IssuerReference struct {
	// Name of the issuer.
	// +required
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Kind of the issuer.
	// +optional
	// +kubebuilder:validation:Enum=Issuer;ClusterIssuer
	// +kubebuilder:default=ClusterIssuer
	Kind string `json:"kind,omitempty"`

	// Group of the issuer.
	// +optional
	// +kubebuilder:default=cert-manager.io
	Group string `json:"group,omitempty"`
}

// DiscoverySpec selects where hostnames are discovered from.
type DiscoverySpec struct {
	// Ingress enables discovery from networking.k8s.io Ingress resources.
	//
	// Unset means "use this source when it is available", which is the default
	// behaviour. It is deliberately left unset rather than defaulted to true:
	// structural defaulting would materialise the value into every stored
	// object, erasing the difference between a source the user required and one
	// they never mentioned.
	// +optional
	Ingress *bool `json:"ingress,omitempty"`

	// HTTPRoutes enables discovery from Gateway API HTTPRoute resources.
	//
	// The watch can only be established if the Gateway API CRDs are present when
	// the operator starts; if Gateway API is installed later, the operator
	// restarts itself to pick it up.
	//
	// Unset means "use it when available". Setting it explicitly to true states
	// a requirement: pruning is then withheld if the CRDs were absent at
	// startup, because the discovered set would be incomplete.
	// +optional
	HTTPRoutes *bool `json:"httpRoutes,omitempty"`

	// Gateways enables discovery from the hostnames declared on Gateway API
	// Gateway listeners.
	//
	// This is not redundant with HTTPRoutes. A route whose spec.hostnames is
	// empty inherits the hostnames its listener allows, so with a wildcard
	// listener -- the common shape behind Envoy Gateway -- the hostname exists
	// only on the Gateway and reading routes alone would discover nothing.
	//
	// Listener protocol is deliberately ignored. A listener may terminate plain
	// HTTP because TLS is already terminated upstream at Application Gateway,
	// which is exactly the topology this operator serves; the hostname is still
	// a hostname the cluster routes.
	//
	// Unset means "use it when available". Setting it explicitly to true states
	// a requirement: pruning is then withheld if the CRDs were absent at
	// startup, because the discovered set would be incomplete.
	// +optional
	Gateways *bool `json:"gateways,omitempty"`

	// NamespaceSelector narrows discovery to matching namespaces. Empty means
	// all namespaces.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
}

// WildcardCertificatePolicySpec describes which wildcards the cluster needs.
type WildcardCertificatePolicySpec struct {
	// Zones is the allowlist of DNS zones issuance may happen inside. It is
	// required and has no permissive default.
	//
	// This is the primary safety boundary. Discovery reacts to Ingress and
	// HTTPRoute resources, so without an allowlist anyone able to create one
	// could trigger ACME issuance and spend the cluster's Let's Encrypt rate
	// limit for a registered domain. Zones at or above a public suffix are
	// rejected, so "*.com" is unreachable by construction.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	Zones []string `json:"zones"`

	// IssueZoneWildcards issues "*.<zone>" for every zone in Zones, whether or
	// not anything in the cluster routes a name under it.
	//
	// Discovery answers "what does the cluster route today", which is empty
	// before the first workload exists -- and an Application Gateway listener
	// cannot reference a Key Vault certificate that does not exist yet, so a
	// new zone is otherwise a chicken-and-egg problem. Set this when the
	// gateway must serve a zone's wildcard regardless of what is deployed
	// behind it.
	//
	// The seeded names pass the same zone allowlist, public-suffix check and
	// certificate cap as a discovered one.
	// +optional
	// +kubebuilder:default=false
	IssueZoneWildcards bool `json:"issueZoneWildcards,omitempty"`

	// MaxCertificates caps how many certificates may be planned. The overflow is
	// reported in status rather than issued. A new certificate that is not planned
	// any more counts for 24 hours, so that a hostname that changes again and again cannot
	// use up what the CA issues.
	//
	// At the cap, certificates that were issued keep their slot and the new one
	// overflows. The alternative -- planning the first N by name -- means adding a
	// zone that sorts early evicts an unrelated certificate, which then gets no new
	// names although it is being served.
	// +optional
	// +kubebuilder:default=10
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	MaxCertificates int32 `json:"maxCertificates,omitempty"`

	// Discovery selects the sources of hostnames.
	// +optional
	Discovery *DiscoverySpec `json:"discovery,omitempty"`

	// Grouping selects how SANs are packed into certificates.
	// +optional
	// +kubebuilder:default=PerZone
	Grouping CertificateGrouping `json:"grouping,omitempty"`

	// IssuerRef names the cert-manager issuer used for DNS-01.
	//
	// Wildcards cannot use HTTP-01, so the issuer must be configured with a
	// DNS-01 solver. DNS-01 never touches the cluster, which is why no pod,
	// Service or Ingress is needed to satisfy the challenge.
	// +required
	IssuerRef IssuerReference `json:"issuerRef"`

	// CertificateNamespace is where the cert-manager Certificate resources, the
	// resulting Secrets and the generated sync resources are created.
	//
	// It cannot be changed, because everything in the old namespace would stay
	// behind and go on feeding Key Vault. A second policy can take over instead, see
	// docs/install.md.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="certificateNamespace cannot be changed. To move the certificates, create a second policy: https://github.com/VileEnd/keyvault_certOperator/blob/main/docs/install.md#move-the-certificates-to-another-namespace"
	CertificateNamespace string `json:"certificateNamespace"`

	// KeyVault identifies the destination vault.
	// +required
	KeyVault KeyVaultSpec `json:"keyVault"`

	// OrphanPolicy decides what happens to no-longer-required certificates.
	//
	// Prune is guarded: pruning is judged against the current discovery pass, so
	// the operator withholds it when that pass found no hostnames or planned
	// nothing at all, or when a source the policy explicitly enabled was
	// unavailable at startup. Each case is reported as PruneWithheld rather than
	// acted on, because a pruned certificate is no longer renewed or synced.
	// cert-manager keeps the issued Secret, unless it runs with
	// --enable-certificate-owner-ref, and with it the certificate gets its name
	// back when its hostnames are back. IssueZoneWildcards plans the wildcard of
	// every zone without discovery, but all other names still depend on it.
	//
	// Each certificate is judged on its own as well: it stays while a hostname on
	// it is routed and no other certificate in Key Vault serves that hostname.
	// +optional
	// +kubebuilder:default=Retain
	OrphanPolicy OrphanPolicy `json:"orphanPolicy,omitempty"`

	// SyncPolicy is applied to every generated sync resource.
	// +optional
	SyncPolicy *SyncPolicySpec `json:"syncPolicy,omitempty"`
}

// PlannedCertificate is one certificate discovery decided the cluster needs.
type PlannedCertificate struct {
	// Name is the cert-manager Certificate and Key Vault certificate name.
	Name string `json:"name"`
	// Zone is the allowlisted zone it was planned under.
	Zone string `json:"zone"`
	// DNSNames are the subject alternative names it must carry, truncated to
	// the first 100. The issued Certificate always carries the full set; only
	// this report is bounded, because an unbounded status field would put every
	// SAN of every certificate into etcd on every reconcile. If one of keptNames is a
	// wildcard that is good for a name, the certificate has only the wildcard,
	// because Let's Encrypt refuses to put both on one.
	// +kubebuilder:validation:MaxItems=100
	DNSNames []string `json:"dnsNames"`
	// KeptNames are names the certificate carries in addition, because a listener
	// may still use it for them: nothing routes them any more, or another
	// certificate covers them now. The listeners below leave them out. A name that
	// nothing routes leaves the certificate at its next renewal, or when an issuance
	// fails. If the certificate cannot be renewed, all of these names leave it before
	// it expires.
	// +optional
	// +kubebuilder:validation:MaxItems=100
	KeptNames []string `json:"keptNames,omitempty"`
	// SecretName is the Secret cert-manager writes.
	SecretName string `json:"secretName"`
	// SecretIdentifier is the versionless Key Vault URI for the listener.
	SecretIdentifier string `json:"secretIdentifier"`
}

// RetainedCertificate is one that stays although the policy does not require it.
type RetainedCertificate struct {
	// Name is the cert-manager Certificate and Key Vault certificate name.
	Name string `json:"name"`
	// Issuer renews it, written as kind/name. It is empty if the Certificate is
	// gone, and then nothing renews it.
	// +optional
	Issuer string `json:"issuer,omitempty"`
}

// SkippedHost records a discovered hostname that was deliberately not covered.
type SkippedHost struct {
	// Host is the hostname.
	Host string `json:"host"`
	// Reason explains why it was skipped.
	Reason string `json:"reason"`
}

// ListenerGuidance is a ready-to-apply Application Gateway listener.
type ListenerGuidance struct {
	// Hostnames for one multi-site listener. Application Gateway allows at most
	// five per listener, so a certificate with more SANs than that yields
	// several entries here.
	// +kubebuilder:validation:MaxItems=5
	Hostnames []string `json:"hostnames"`
	// KeyVaultSecretID is the versionless secret identifier to configure. Using
	// a versioned one would permanently disable automatic rotation.
	KeyVaultSecretID string `json:"keyVaultSecretID"`
}

// ApplicationGatewayGuidance is emitted as data for Terraform or the CLI to
// consume. The operator holds no ARM permissions and never writes gateway
// configuration itself.
type ApplicationGatewayGuidance struct {
	// Listeners is the set of listeners needed to serve every planned
	// certificate, truncated to 100. ListenerCount reports the true total.
	//
	// While the condition Discovered is False, a pass may have missed hostnames.
	// The list then keeps what it had, so that a tool applying it does not remove
	// a listener that is in use.
	// +optional
	// +kubebuilder:validation:MaxItems=100
	Listeners []ListenerGuidance `json:"listeners,omitempty"`

	// ListenerCount is how many listeners the plan actually needs.
	//
	// Worth reading rather than counting the list above: Application Gateway
	// allows 100 active listeners per gateway, hard, so a count above 100 does
	// not merely mean this report was truncated -- it means the plan does not
	// fit on one gateway.
	// +optional
	ListenerCount int32 `json:"listenerCount,omitempty"`
}

// WildcardCertificatePolicyStatus reports the observed state of discovery.
type WildcardCertificatePolicyStatus struct {
	// Conditions holds Ready, Discovered, CertManagerAvailable and
	// CertificatesReady. Ready means that the policy did its part: it found the
	// hostnames and asked for the certificates. CertificatesReady means that they
	// are issued and in Key Vault.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// ObservedGeneration is the .metadata.generation this status was computed from.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// DiscoveredHosts counts the hostnames found. It is a count rather than a
	// list because a large cluster would otherwise put an unbounded value into
	// etcd.
	// +optional
	DiscoveredHosts int32 `json:"discoveredHosts,omitempty"`

	// RequiredCertificates is the planned certificate set. It is bounded by
	// spec.maxCertificates, which the API server caps at 100.
	// +optional
	// +kubebuilder:validation:MaxItems=100
	RequiredCertificates []PlannedCertificate `json:"requiredCertificates,omitempty"`

	// RequiredCertificateCount is how many certificates the plan contains.
	// +optional
	RequiredCertificateCount int32 `json:"requiredCertificateCount,omitempty"`

	// RetainedCertificates are certificates that this policy generated and does not
	// require any more. They go on being renewed and synced, but a change to the
	// policy does not reach them: one expires if its issuer is removed, or if the CA
	// refuses one of its names. When no listener uses such a certificate, delete its
	// Certificate, its Secret and its sync resource.
	// +optional
	// +kubebuilder:validation:MaxItems=100
	RetainedCertificates []RetainedCertificate `json:"retainedCertificates,omitempty"`

	// SkippedHosts lists hostnames that were not covered, with reasons. It is
	// truncated to a bounded sample; SkippedHostCount reports the true total.
	// +optional
	// +kubebuilder:validation:MaxItems=50
	SkippedHosts []SkippedHost `json:"skippedHosts,omitempty"`

	// SkippedHostCount is the total number of skipped hostnames.
	// +optional
	SkippedHostCount int32 `json:"skippedHostCount,omitempty"`

	// ApplicationGateway is the listener configuration to apply out of band.
	// +optional
	ApplicationGateway *ApplicationGatewayGuidance `json:"applicationGateway,omitempty"`

	// LastDiscoveryTime is when discovery last completed.
	// +optional
	LastDiscoveryTime *metav1.Time `json:"lastDiscoveryTime,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=wcp,categories=certsync
// +kubebuilder:printcolumn:name="Zones",type=string,JSONPath=`.spec.zones`
// +kubebuilder:printcolumn:name="Certificates",type=integer,JSONPath=`.status.requiredCertificateCount`
// +kubebuilder:printcolumn:name="Hosts",type=integer,JSONPath=`.status.discoveredHosts`,priority=1
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:printcolumn:name="Certs Ready",type=string,JSONPath=`.status.conditions[?(@.type=="CertificatesReady")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Skipped",type=integer,JSONPath=`.status.skippedHostCount`

// WildcardCertificatePolicy discovers the hostnames the cluster routes, decides
// which wildcard certificates cover them, has cert-manager issue those, and
// keeps them synced into Azure Key Vault.
//
// It exists because Application Gateway's per-gateway limits -- 100 backend
// pools, 100 backend HTTP settings, 100 active listeners, 100 SSL certificates,
// all hard -- make one listener per service unworkable past roughly a hundred
// applications. A handful of wildcard certificates uses a few percent of those
// budgets no matter how many services sit behind the in-cluster proxy.
type WildcardCertificatePolicy struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec WildcardCertificatePolicySpec `json:"spec"`
	// +optional
	Status WildcardCertificatePolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WildcardCertificatePolicyList contains a list of WildcardCertificatePolicy.
type WildcardCertificatePolicyList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WildcardCertificatePolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &WildcardCertificatePolicy{}, &WildcardCertificatePolicyList{})
		return nil
	})
}
