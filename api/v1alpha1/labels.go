package v1alpha1

const (
	// LabelManaged marks the Secrets this operator is allowed to read.
	//
	// The manager's cache is restricted to Secrets carrying this label, so the
	// operator never holds unrelated Secrets -- or their private keys -- in
	// memory. Generated certificates get the label stamped on their Secret via
	// cert-manager's secretTemplate; a hand-written sync needs it applied to the
	// Secret directly.
	LabelManaged = "certsync.vileend.io/managed"
	// LabelManagedValue is the value expected for LabelManaged.
	LabelManagedValue = "true"

	// LabelPolicy records which WildcardCertificatePolicy generated a resource.
	LabelPolicy = "certsync.vileend.io/policy"
	// LabelCertificate records the planned certificate a resource belongs to.
	LabelCertificate = "certsync.vileend.io/certificate"

	// AnnotationCovers records what a generated certificate is for: "zone:x.com" or
	// "name:x.com". The policy finds it again by this when its hostnames change, so it
	// keeps its name, which is what a listener refers to. The Secret has it as well,
	// because that stays when the policy is deleted.
	AnnotationCovers = "certsync.vileend.io/covers"

	// AnnotationNamesChanged records the last times that the operator changed the DNS names of a
	// generated Certificate, separated by spaces. While the CA works on them, they stay for an
	// hour from then on, and after ten changes within a day, new names wait.
	AnnotationNamesChanged = "certsync.vileend.io/names-changed"

	// FinalizerName is what versions before 0.2.0 set on their resources. The
	// operator only removes it: deleting a resource never touches Key Vault, so
	// there is nothing to finish first, and a finalizer blocks the deletion while
	// the operator is not running.
	FinalizerName = "certsync.vileend.io/finalizer"
)
