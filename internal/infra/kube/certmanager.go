package kube

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/validate/content"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// certificateGroupKind is the cert-manager type this operator creates.
var certificateGroupKind = schema.GroupKind{Group: "cert-manager.io", Kind: "Certificate"}

// CertificateWriter creates and updates the cert-manager Certificate resources
// that back each planned wildcard.
//
// Issuance is delegated rather than implemented. cert-manager already performs
// ACME DNS-01 against Azure DNS with workload identity, owns renewal timing and
// tracks rate limits; re-implementing that here would duplicate it badly. It
// also means this operator needs no Azure DNS permissions at all.
type CertificateWriter struct {
	Client client.Client
	Mapper meta.RESTMapper
}

// NewCertificateWriter wires a CertificateWriter.
func NewCertificateWriter(c client.Client, mapper meta.RESTMapper) *CertificateWriter {
	return &CertificateWriter{Client: c, Mapper: mapper}
}

// Available reports whether cert-manager's Certificate CRD is installed.
//
// This is probed on every reconcile rather than once at startup, using a mapper
// that reloads on a miss, so installing cert-manager after the operator does not
// require a restart. When it is missing the policy controller degrades loudly --
// it still reports the certificates the cluster needs -- instead of failing.
func (w *CertificateWriter) Available(_ context.Context) (bool, error) {
	return Served(w.Mapper, certificateGroupKind, "v1")
}

// Existing describes what the policy has generated in namespace so far. The
// Certificates say what is asked for and when they renew, and the sync resources
// say what is in Key Vault. The Secrets say what was there when a Certificate or its
// sync resource was deleted, because cert-manager leaves them.
//
// Of other policies it returns only the Secrets. They are there both while a
// certificate is in use and after it was pruned.
func (w *CertificateWriter) Existing(ctx context.Context, namespace, policy string) (own, others []domain.ExistingCertificate, err error) {
	syncs, certs, err := w.generated(ctx, namespace, policy)
	if err != nil {
		return nil, nil, err
	}

	found := map[string]domain.ExistingCertificate{}
	for i := range syncs {
		status := &syncs[i].Status
		found[syncs[i].Name] = domain.ExistingCertificate{
			Name: syncs[i].Name, Covers: syncs[i].Annotations[v1alpha1.AnnotationCovers],
			Created: syncs[i].CreationTimestamp.Time, Issued: status.DNSNames, NotAfter: timeOf(status.NotAfter),
		}
	}
	for i := range certs {
		cert := &certs[i]
		have := found[cert.Name]
		have.Name = cert.Name
		have.Covers = cmp.Or(cert.Annotations[v1alpha1.AnnotationCovers], have.Covers)
		have.Created = cert.CreationTimestamp.Time
		have.DNSNames = cert.Spec.DNSNames
		have.NameChanges = nameChanges(cert)
		have.IssuingSince = since(cert, cmapi.CertificateConditionIssuing, cmmeta.ConditionTrue)
		have.ReadySince = since(cert, cmapi.CertificateConditionReady, cmmeta.ConditionTrue)
		ready := condition(cert, cmapi.CertificateConditionReady)
		have.Behind = ready != nil && ready.ObservedGeneration != cert.Generation

		// Without the Secret, cert-manager does not know these two times. The certificate
		// is due then, and the one in Key Vault expires when it always did.
		notReadySince := since(cert, cmapi.CertificateConditionReady, cmmeta.ConditionFalse)
		have.RenewalTime = cmp.Or(timeOf(cert.Status.RenewalTime), notReadySince)
		have.NotAfter = cmp.Or(timeOf(cert.Status.NotAfter), have.NotAfter)

		// cert-manager remembers a failure until it has issued something, which can take
		// months. One from before there was anything to issue says nothing about now.
		due := have.RenewalTime
		if !notReadySince.IsZero() && notReadySince.Before(due) {
			due = notReadySince
		}
		have.RenewalFailed = cert.Status.LastFailureTime != nil && !cert.Status.LastFailureTime.Time.Before(due)
		// After a failed renewal the certificate is still Ready, because the one
		// it has is good. It is not when its names changed.
		have.Failed = have.RenewalFailed && have.ReadySince.IsZero()
		found[cert.Name] = have
	}

	var secrets corev1.SecretList
	if err := w.Client.List(ctx, &secrets, client.InNamespace(namespace), client.HasLabels{v1alpha1.LabelPolicy}); err != nil {
		return nil, nil, fmt.Errorf("listing the Secrets of generated certificates: %w", err)
	}
	for i := range secrets.Items {
		secret := &secrets.Items[i]
		name, ok := strings.CutSuffix(secret.Name, app.SecretSuffix)
		if !ok || domain.ValidateVaultCertificateName(name) != nil || secret.Labels[v1alpha1.LabelCertificate] != LabelValue(name) {
			continue // Not one of ours, or a copy of one.
		}
		mine := secret.Labels[v1alpha1.LabelPolicy] == LabelValue(policy)
		have, exists := found[name]
		if !exists || !mine {
			have = domain.ExistingCertificate{Name: name, Created: secret.CreationTimestamp.Time, Gone: true}
			if mine {
				have.Covers = secret.Annotations[v1alpha1.AnnotationCovers]
			}
		}
		// If nobody can tell what is in there, the name is still taken, except for a
		// certificate that would get the same one.
		if certs, err := domain.ParseCertificates(secret.Data[corev1.TLSCertKey]); err == nil && !isTemporary(secret, certs[0]) &&
			canBeOurs(certs[0].DNSNames) {
			have.InSecret = certs[0].DNSNames
			if have.Gone {
				have.NotAfter = certs[0].NotAfter
			}
		}
		if mine {
			found[name] = have
		} else {
			others = append(others, have)
		}
	}
	return slices.SortedFunc(maps.Values(found), func(a, b domain.ExistingCertificate) int {
		return strings.Compare(a.Name, b.Name)
	}), others, nil
}

// canBeOurs reports whether the operator can have asked for a certificate with these
// names. Whoever may write Secrets decides what is in one, and the names end up in the
// status of the policy, which has a limit.
func canBeOurs(dnsNames []string) bool {
	return len(dnsNames) <= domain.MaxDNSNamesPerCertificate &&
		!slices.ContainsFunc(dnsNames, func(name string) bool { return len(name) > content.DNS1123SubdomainMaxLength })
}

// Remove deletes the Certificates and sync resources with these names that the
// policy generated. It tries all of them and returns every error.
func (w *CertificateWriter) Remove(ctx context.Context, namespace, policy string, names []string) (errs []error) {
	if len(names) == 0 {
		return nil
	}
	syncs, certs, err := w.generated(ctx, namespace, policy)
	if err != nil {
		return []error{err}
	}
	remove := func(kind string, obj client.Object) {
		if !slices.Contains(names, obj.GetName()) {
			return
		}
		if err := client.IgnoreNotFound(w.Client.Delete(ctx, obj)); err != nil {
			errs = append(errs, fmt.Errorf("pruning %s %s/%s: %w", kind, namespace, obj.GetName(), err))
		}
	}
	for i := range syncs {
		remove("sync resource", &syncs[i])
	}
	for i := range certs {
		remove("certificate", &certs[i])
	}
	return errs
}

// generated lists the policy's sync resources and Certificates. Without cert-manager
// there are no Certificates to list.
func (w *CertificateWriter) generated(ctx context.Context, namespace, policy string) (
	[]v1alpha1.KeyVaultCertificateSync, []cmapi.Certificate, error,
) {
	opts := []client.ListOption{
		client.InNamespace(namespace), client.MatchingLabels{v1alpha1.LabelPolicy: LabelValue(policy)},
	}
	var syncs v1alpha1.KeyVaultCertificateSyncList
	if err := w.Client.List(ctx, &syncs, opts...); err != nil {
		return nil, nil, fmt.Errorf("listing generated sync resources: %w", err)
	}
	available, err := w.Available(ctx)
	if err != nil {
		return nil, nil, err
	}
	var certs cmapi.CertificateList
	if available {
		if err := w.Client.List(ctx, &certs, opts...); err != nil {
			return nil, nil, fmt.Errorf("listing generated certificates: %w", err)
		}
	}
	return syncs.Items, certs.Items, nil
}

// condition returns the condition of this kind, or nil if there is none.
func condition(cert *cmapi.Certificate, kind cmapi.CertificateConditionType) *cmapi.CertificateCondition {
	for i := range cert.Status.Conditions {
		if cert.Status.Conditions[i].Type == kind {
			return &cert.Status.Conditions[i]
		}
	}
	return nil
}

// since returns when the condition got this status, and the zero time if it has
// another one.
func since(cert *cmapi.Certificate, kind cmapi.CertificateConditionType, status cmmeta.ConditionStatus) time.Time {
	if have := condition(cert, kind); have != nil && have.Status == status {
		return timeOf(have.LastTransitionTime)
	}
	return time.Time{}
}

// timeOf returns the time, or the zero time if there is none.
func timeOf(t *metav1.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.Time
}

// Readiness returns the Certificate's Ready condition in the form that every other
// resource has, or nil if there is none yet. After a failed issuance its message
// ends in when that was and what went wrong.
func Readiness(cert *cmapi.Certificate) *metav1.Condition {
	ready := condition(cert, cmapi.CertificateConditionReady)
	if ready == nil {
		return nil
	}
	out := &metav1.Condition{
		Type: string(ready.Type), Status: metav1.ConditionStatus(ready.Status), ObservedGeneration: ready.ObservedGeneration,
		Reason: ready.Reason, Message: ready.Message,
	}
	if ready.LastTransitionTime != nil {
		out.LastTransitionTime = *ready.LastTransitionTime
	}
	if failed := cert.Status.LastFailureTime; failed != nil {
		out.Message += "; the last attempt failed at " + failed.UTC().Format(time.RFC3339)
		if issuing := condition(cert, cmapi.CertificateConditionIssuing); issuing != nil && issuing.Status == cmmeta.ConditionFalse {
			// The CA's words, and a command may follow. In quotes both stay apart.
			out.Message += fmt.Sprintf(": %q", issuing.Message)
		}
	}
	return out
}

// Issuer names the issuer of a Certificate as kind/name.
func Issuer(cert *cmapi.Certificate) string {
	return cmp.Or(cert.Spec.IssuerRef.Kind, cmapi.IssuerKind) + "/" + cert.Spec.IssuerRef.Name
}

// CertificateRequest is one Certificate to create or update.
type CertificateRequest struct {
	Name       string
	Namespace  string
	Covers     string
	SecretName string
	DNSNames   []string
	IssuerRef  cmmeta.IssuerReference
	// Now is written down if the names change.
	Now time.Time
}

// nameChanges reads when the names of a Certificate changed. What nobody can read is left out.
func nameChanges(cert *cmapi.Certificate) (changes []time.Time) {
	for _, text := range strings.Fields(cert.Annotations[v1alpha1.AnnotationNamesChanged]) {
		if changed, err := time.Parse(time.RFC3339, text); err == nil {
			changes = append(changes, changed)
		}
	}
	return changes
}

// Ensure creates or updates the Certificate, leaving it owned by the policy, and
// returns it as the API server has it now.
func (w *CertificateWriter) Ensure(ctx context.Context, policy client.Object, req CertificateRequest) (*cmapi.Certificate, error) {
	cert := &cmapi.Certificate{
		ObjectMeta: metav1.ObjectMeta{Name: req.Name, Namespace: req.Namespace},
	}

	_, err := controllerutil.CreateOrUpdate(ctx, w.Client, cert, func() error {
		if err := Claim(policy, cert, req.Name, req.Covers, w.Client.Scheme()); err != nil {
			return err
		}
		cert.Labels[v1alpha1.LabelManaged] = v1alpha1.LabelManagedValue

		if cert.ResourceVersion != "" && !slices.Equal(cert.Spec.DNSNames, req.DNSNames) {
			changes := append(nameChanges(cert), req.Now)
			var text []string
			for _, changed := range changes[max(0, len(changes)-domain.MaxNameChanges):] {
				text = append(text, changed.UTC().Format(time.RFC3339))
			}
			cert.Annotations[v1alpha1.AnnotationNamesChanged] = strings.Join(text, " ")
		}
		cert.Spec.SecretName = req.SecretName
		cert.Spec.DNSNames = req.DNSNames
		cert.Spec.IssuerRef = req.IssuerRef

		// The label has to reach the *Secret*, not just the Certificate: the
		// manager's cache only watches labelled Secrets, so without this the
		// issued certificate would be invisible to the sync controller.
		cert.Spec.SecretTemplate = &cmapi.CertificateSecretTemplate{
			Labels: map[string]string{
				v1alpha1.LabelManaged:     v1alpha1.LabelManagedValue,
				v1alpha1.LabelPolicy:      cert.Labels[v1alpha1.LabelPolicy],
				v1alpha1.LabelCertificate: cert.Labels[v1alpha1.LabelCertificate],
			},
			// The Secret is all that stays if the policy is deleted. This tells a policy that is
			// created again which certificate was in use. cert-manager writes it to the Secret
			// without issuing anything.
			Annotations: map[string]string{v1alpha1.AnnotationCovers: req.Covers},
		}

		// PKCS#8 is the only private key encoding Key Vault accepts. The
		// PKCS#12 encoder normalises it anyway, but asking cert-manager for it
		// directly keeps the Secret usable by anything else that reads it.
		cert.Spec.PrivateKey = &cmapi.CertificatePrivateKey{
			Encoding:       cmapi.PKCS8,
			RotationPolicy: cmapi.RotationPolicyAlways,
		}

		// Bound the CertificateRequest history so renewals do not accumulate.
		limit := int32(1)
		cert.Spec.RevisionHistoryLimit = &limit
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ensuring certificate %s/%s: %w", req.Namespace, req.Name, err)
	}
	return cert, nil
}
