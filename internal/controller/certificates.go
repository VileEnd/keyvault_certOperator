package controller

import (
	"context"
	"fmt"
	"slices"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
)

// generated is what the policy has for one certificate.
type generated struct {
	name        string
	certificate *cmapi.Certificate
	sync        *v1alpha1.KeyVaultCertificateSync
	// err is why one of the two is missing.
	err error
	// retained means that the policy does not require the certificate any more.
	retained bool
	// leaving means that Prune removes it as soon as it is a day old.
	leaving bool
}

// problem is what keeps a certificate from being served.
type problem struct {
	reason, message string
	// since is zero when nobody knows.
	since time.Time
}

// problem returns nil when the certificate is issued and in Key Vault.
//
// Being Ready counts only for what the resources ask for now. After a new hostname
// cert-manager still has the old certificate, and the sync is Ready with it.
func (g generated) problem() *problem {
	if g.certificate == nil {
		return &problem{reason: ReasonNotIssued, message: g.err.Error()}
	}
	if why, since := unready(g.certificate, kube.Readiness(g.certificate)); why != "" {
		return &problem{ReasonNotIssued, fmt.Sprintf("%s; see: kubectl describe certificate -n %s %s",
			why, g.certificate.Namespace, g.certificate.Name), since}
	}
	if g.sync == nil {
		return &problem{reason: ReasonNotSynced, message: g.err.Error()}
	}
	if why, since := unready(g.sync, meta.FindStatusCondition(g.sync.Status.Conditions, v1alpha1.ConditionReady)); why != "" {
		return &problem{ReasonNotSynced, "issued, but its sync is not ready: " + why, since}
	}
	return nil
}

// unready says why an object is not Ready for what it asks for now, and since when.
func unready(obj client.Object, ready *metav1.Condition) (why string, since time.Time) {
	switch {
	case ready == nil:
		return "nothing has worked on it yet", obj.GetCreationTimestamp().Time
	case ready.Status != metav1.ConditionTrue:
		return ready.Reason + ": " + ready.Message, ready.LastTransitionTime.Time
	case ready.ObservedGeneration != obj.GetGeneration():
		return "nothing has worked on its latest change yet", time.Time{}
	default:
		return "", time.Time{}
	}
}

// recordCertificates reports whether every certificate the policy looks after is
// issued and in Key Vault. The condition, its message and the metric come from the
// same judgement. Ready is not affected, see v1alpha1.ConditionCertificatesReady.
func (r *WildcardCertificatePolicyReconciler) recordCertificates(
	policy *v1alpha1.WildcardCertificatePolicy, certs []generated,
) {
	// A problem that nobody knows the beginning of began when this policy noticed.
	noticed := r.Clock.Now()
	before := meta.FindStatusCondition(policy.Status.Conditions, v1alpha1.ConditionCertificatesReady)
	if before != nil && before.Status == metav1.ConditionFalse {
		noticed = before.LastTransitionTime.Time
	}

	certificatePendingSince.DeletePartialMatch(prometheus.Labels{"policy": policy.Name})
	var retained []v1alpha1.RetainedCertificate
	var first *problem
	var firstName string
	waiting, total := 0, len(certs)
	for _, cert := range certs {
		name := cert.name
		if cert.retained {
			name += " (retained)"
			entry := v1alpha1.RetainedCertificate{Name: cert.name}
			if cert.certificate != nil {
				entry.Issuer = kube.Issuer(cert.certificate)
			}
			retained = append(retained, entry)
		}

		found := cert.problem()
		if found == nil {
			continue
		}
		if cert.leaving {
			total--
			continue
		}
		if waiting++; first == nil {
			first, firstName = found, name
		}
		if cert.retained {
			continue
		}
		since := found.since
		if since.IsZero() {
			since = noticed
		}
		certificatePendingSince.WithLabelValues(policy.Name, cert.name).Set(float64(since.Unix()))
	}
	policy.Status.RetainedCertificates = truncate(retained, maxReportedCertificates)

	if first == nil {
		setTrue(&policy.Status.Conditions, v1alpha1.ConditionCertificatesReady, ReasonSynced,
			fmt.Sprintf("%d certificate(s) issued and in Key Vault", total), policy.Generation)
		return
	}
	setFalse(&policy.Status.Conditions, v1alpha1.ConditionCertificatesReady, first.reason,
		fmt.Sprintf("%d of %d certificate(s) not ready, first %s: %s", waiting, total, firstName, first.message),
		policy.Generation)
}

// orphaned reads what became of the certificates that are not planned any more and
// stay nevertheless. While discovery is in doubt, status still lists those it had
// as required, and they are required here as well.
func (r *WildcardCertificatePolicyReconciler) orphaned(
	ctx context.Context, policy *v1alpha1.WildcardCertificatePolicy, orphans []domain.Orphan,
) []generated {
	certs := make([]generated, 0, len(orphans))
	for _, orphan := range orphans {
		cert := generated{name: orphan.Name, retained: !slices.ContainsFunc(policy.Status.RequiredCertificates,
			func(required v1alpha1.PlannedCertificate) bool { return required.Name == orphan.Name })}
		cert.leaving = cert.retained && orphan.OnlyNew && policy.Spec.OrphanPolicy == v1alpha1.OrphanPrune
		key := client.ObjectKey{Namespace: policy.Spec.CertificateNamespace, Name: orphan.Name}

		certificate, sync := &cmapi.Certificate{}, &v1alpha1.KeyVaultCertificateSync{}
		if cert.err = r.Get(ctx, key, certificate); cert.err == nil {
			cert.certificate = certificate
			if cert.err = r.Get(ctx, key, sync); cert.err == nil {
				cert.sync = sync
			}
		}
		certs = append(certs, cert)
	}
	return certs
}
