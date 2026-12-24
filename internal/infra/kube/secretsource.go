// Package kube adapts Kubernetes resources to the ports declared in internal/app.
package kube

import (
	"context"
	"crypto/x509"
	"fmt"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"

	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// SecretSource implements app.CertificateSource over a Kubernetes client.
type SecretSource struct {
	Reader client.Reader
}

// NewSecretSource wires a SecretSource.
func NewSecretSource(reader client.Reader) *SecretSource {
	return &SecretSource{Reader: reader}
}

// Load reads a kubernetes.io/tls Secret and parses it into a bundle.
//
// The Secret's type is checked rather than assumed. "kubectl create secret tls"
// validates little more than that the key and certificate pair up, so the
// parsing in the domain layer treats the contents as untrusted -- it identifies
// the leaf by key match and rebuilds the chain rather than trusting order.
func (s *SecretSource) Load(ctx context.Context, ref app.SecretRef) (*domain.Bundle, error) {
	var secret corev1.Secret
	key := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
	if err := s.Reader.Get(ctx, key, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			// Wrapped so that apierrors.IsNotFound still reports true upstream:
			// the controller distinguishes "not issued yet" from a real failure.
			return nil, fmt.Errorf("secret %s not found "+
				"(if cert-manager has yet to issue it, see: kubectl describe certificate -n %s; "+
				"if it exists, check it carries the %s=%s label, without which it is "+
				"outside this operator's cache): %w",
				ref, ref.Namespace, v1alpha1.LabelManaged, v1alpha1.LabelManagedValue, err)
		}
		return nil, fmt.Errorf("reading secret %s: %w", ref, err)
	}

	if secret.Type != corev1.SecretTypeTLS {
		return nil, fmt.Errorf("%w: secret %s has type %q, want %q",
			domain.ErrInvalidSource, ref, secret.Type, corev1.SecretTypeTLS)
	}

	certPEM, ok := secret.Data[corev1.TLSCertKey]
	if !ok || len(certPEM) == 0 {
		return nil, fmt.Errorf("%w: secret %s has no %s", domain.ErrInvalidSource, ref, corev1.TLSCertKey)
	}
	keyPEM, ok := secret.Data[corev1.TLSPrivateKeyKey]
	if !ok || len(keyPEM) == 0 {
		return nil, fmt.Errorf("%w: secret %s has no %s", domain.ErrInvalidSource, ref, corev1.TLSPrivateKeyKey)
	}
	if len(certPEM) > maxPEM || len(keyPEM) > maxPEM {
		return nil, fmt.Errorf("%w: secret %s has more than %d KiB in %s or %s, which no certificate needs",
			domain.ErrInvalidSource, ref, maxPEM>>10, corev1.TLSCertKey, corev1.TLSPrivateKeyKey)
	}

	bundle, err := domain.ParseBundle(certPEM, keyPEM)
	if err != nil {
		// The error deliberately names only the Secret and the failure mode.
		// Certificate and key material must never reach the logs.
		return nil, fmt.Errorf("parsing secret %s: %w", ref, err)
	}
	if isTemporary(&secret, bundle.Leaf) {
		// Not issued yet, so it gets the answer for a Secret that is not there.
		return nil, &apierrors.StatusError{ErrStatus: metav1.Status{
			Reason: metav1.StatusReasonNotFound,
			Message: fmt.Sprintf("secret %s holds a temporary certificate that cert-manager signed itself; "+
				"the sync waits for the real one", ref),
		}}
	}
	return bundle, nil
}

// isTemporary reports whether cert-manager signed the certificate itself. The
// annotation cert-manager.io/issue-temporary-certificate has it do so, to fill the
// Secret until the real certificate is issued.
//
// A private CA can have the issuer's name as well, so a second mark has to agree:
// cert-manager wrote the Secret and names no issuer in it. Before version 1.13 it
// always named one, but put a fixed serial number into the subject.
func isTemporary(secret *corev1.Secret, leaf *x509.Certificate) bool {
	_, writtenByCertManager := secret.Annotations[cmapi.CertificateNameKey]
	_, namesIssuer := secret.Annotations[cmapi.IssuerNameAnnotationKey]
	return leaf.Issuer.CommonName == "cert-manager.local" &&
		(writtenByCertManager && !namesIssuer || leaf.Subject.SerialNumber == "1234567890")
}
