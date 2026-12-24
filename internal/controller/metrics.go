// Package controller contains the Kubernetes adapters that drive the use cases
// in internal/app. The controllers stay thin: they translate resources into use
// case calls and translate the results back into conditions, events and requeue
// decisions.
package controller

import (
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
)

var (
	syncTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "certsync_sync_total",
		Help: "Certificate syncs by outcome.",
	}, []string{"namespace", "name", "result"})

	// certificateNotAfter is the metric that actually earns its keep. Reconcile
	// counters cannot distinguish a healthy operator from one that is running
	// happily while every certificate quietly ages out; an expiry timestamp can.
	certificateNotAfter = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "certsync_certificate_not_after_timestamp_seconds",
		Help: "Expiry of the synced certificate, in unix seconds.",
	}, []string{"namespace", "name", "certificate"})

	lastSuccessTimestamp = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "certsync_last_success_timestamp_seconds",
		Help: "When this resource last reconciled successfully, in unix seconds.",
	}, []string{"namespace", "name"})

	certificatesRequired = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "certsync_certificates_required",
		Help: "Certificates a policy currently requires.",
	}, []string{"policy"})

	hostsSkipped = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "certsync_hosts_skipped",
		Help: "Discovered hostnames a policy is not covering.",
	}, []string{"policy"})

	// The next two hold a time instead of 0 or 1. The time is also in status, so an
	// alert on it does not start again with every restart of the operator.
	notReadySince = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "certsync_not_ready_since_timestamp_seconds",
		Help: "When a resource stopped being Ready, in unix seconds. Absent while it is Ready.",
	}, []string{"kind", "namespace", "name"})

	certificatePendingSince = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "certsync_certificate_pending_since_timestamp_seconds",
		Help: "Since when a certificate a policy requires is not issued or not ready in Key Vault, in unix seconds. Absent once it is.",
	}, []string{"policy", "certificate"})

	// hostsSkipped counts what lies outside of all zones as well, which is not a
	// problem. This one counts only what somebody has to look at.
	hostsUncovered = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "certsync_hosts_uncovered",
		Help: "Hostnames that a policy has skipped although they are in one of its zones, by reason.",
	}, []string{"policy", "reason"})
)

// The values of the label kind.
const (
	kindSync   = "KeyVaultCertificateSync"
	kindPolicy = "WildcardCertificatePolicy"
)

func init() {
	metrics.Registry.MustRegister(
		syncTotal,
		certificateNotAfter,
		lastSuccessTimestamp,
		certificatesRequired,
		hostsSkipped,
		notReadySince,
		certificatePendingSince,
		hostsUncovered,
	)
}

// exportReadiness publishes since when a resource has not been Ready.
func exportReadiness(kind string, obj client.Object, conditions []metav1.Condition) {
	ready := meta.FindStatusCondition(conditions, v1alpha1.ConditionReady)
	if ready == nil || ready.Status == metav1.ConditionTrue {
		notReadySince.DeleteLabelValues(kind, obj.GetNamespace(), obj.GetName())
		return
	}
	notReadySince.WithLabelValues(kind, obj.GetNamespace(), obj.GetName()).Set(float64(ready.LastTransitionTime.Unix()))
}

// exportSync publishes what status says. That also happens at the start of a pass:
// after a restart, the expiry would otherwise be missing for as long as the passes
// fail, which is when it matters.
func exportSync(sync *v1alpha1.KeyVaultCertificateSync) {
	if sync.Status.NotAfter != nil {
		certificateNotAfter.WithLabelValues(sync.Namespace, sync.Name, sync.Status.CertificateName).
			Set(float64(sync.Status.NotAfter.Unix()))
	}
	if sync.Status.LastSyncTime != nil {
		lastSuccessTimestamp.WithLabelValues(sync.Namespace, sync.Name).Set(float64(sync.Status.LastSyncTime.Unix()))
	}
	exportReadiness(kindSync, sync, sync.Status.Conditions)
}

// forgetSync drops everything measured for a sync resource that is gone. A
// series that stays would go on reporting an expiry nobody works on any more.
func forgetSync(key types.NamespacedName) {
	labels := prometheus.Labels{"namespace": key.Namespace, "name": key.Name}
	syncTotal.DeletePartialMatch(labels)
	certificateNotAfter.DeletePartialMatch(labels)
	lastSuccessTimestamp.DeletePartialMatch(labels)
	notReadySince.DeleteLabelValues(kindSync, key.Namespace, key.Name)
}

// forgetPolicy does the same for a policy.
func forgetPolicy(name string) {
	labels := prometheus.Labels{"policy": name}
	certificatesRequired.DeletePartialMatch(labels)
	hostsSkipped.DeletePartialMatch(labels)
	certificatePendingSince.DeletePartialMatch(labels)
	hostsUncovered.DeletePartialMatch(labels)
	notReadySince.DeleteLabelValues(kindPolicy, "", name)
}
