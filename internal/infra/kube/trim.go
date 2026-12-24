package kube

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
)

const (
	// maxHosts is how many hostnames count of one Ingress. A policy cannot ask for more names.
	maxHosts = 10_000
	// maxPEM is how large each entry of a Secret may be. The chain of a certificate is much
	// smaller, but somebody can have put all public CAs behind it.
	maxPEM = 256 << 10
	// maxCertificate is far above the size of any Certificate that the operator writes.
	maxCertificate = 64 << 10
	// maxMessage is how much of a condition's message stays. The CA can give a reason for each
	// name, and that must not make a Certificate of ours too large.
	maxMessage = 4 << 10

	// annotationTrimmed is only in the cache. It marks an object that had more than fits.
	annotationTrimmed = "certsync.vileend.io/trimmed"
)

// Trim reduces an object to what the operator reads, before the cache keeps it. Otherwise
// whoever may create routes decides how much memory the operator needs, and beyond its limit it
// would be stopped and could not renew anything.
//
// What the operator writes stays complete, because it would write back what is left.
func Trim(in any) (any, error) {
	switch obj := in.(type) {
	case *networkingv1.Ingress:
		hosts := make([]string, 0, len(obj.Spec.Rules))
		for _, rule := range obj.Spec.Rules {
			hosts = append(hosts, rule.Host)
		}
		for _, tls := range obj.Spec.TLS {
			hosts = append(hosts, tls.Hosts...)
		}
		trimmed := &networkingv1.Ingress{ObjectMeta: identity(&obj.ObjectMeta)}
		_, before := obj.Annotations[annotationTrimmed]
		if hosts = compact(hosts); len(hosts) > maxHosts || before {
			hosts = compact(hosts[:min(len(hosts), maxHosts)])
			trimmed.Annotations = map[string]string{annotationTrimmed: ""}
		}
		if len(hosts) > 0 {
			trimmed.Spec.TLS = []networkingv1.IngressTLS{{Hosts: hosts}}
		}
		return trimmed, nil
	case *gatewayv1.HTTPRoute:
		return &gatewayv1.HTTPRoute{
			ObjectMeta: identity(&obj.ObjectMeta),
			Spec:       gatewayv1.HTTPRouteSpec{Hostnames: compact(obj.Spec.Hostnames)},
		}, nil
	case *gatewayv1.Gateway:
		var hosts []gatewayv1.Hostname
		for _, listener := range obj.Spec.Listeners {
			// One without a hostname matches everything the gateway receives. There is no
			// name to derive a certificate from.
			if listener.Hostname != nil {
				hosts = append(hosts, *listener.Hostname)
			}
		}
		trimmed := &gatewayv1.Gateway{ObjectMeta: identity(&obj.ObjectMeta)}
		for _, host := range compact(hosts) {
			trimmed.Spec.Listeners = append(trimmed.Spec.Listeners, gatewayv1.Listener{Hostname: &host})
		}
		return trimmed, nil
	case *corev1.Namespace:
		trimmed := &corev1.Namespace{ObjectMeta: identity(&obj.ObjectMeta)}
		trimmed.Labels = obj.Labels
		return trimmed, nil
	case *cmapi.Certificate:
		// cert-manager can make one for each Ingress. [Claim] never lets the operator write one
		// that belongs to somebody else. The operator needs only its owner, and whether it is
		// issued: somebody can have taken over one that a policy still looks after.
		owner := metav1.GetControllerOf(obj)
		if _, ours := obj.Labels[v1alpha1.LabelPolicy]; !ours && (owner == nil || owner.Kind != "WildcardCertificatePolicy") {
			trimmed := &cmapi.Certificate{ObjectMeta: identity(&obj.ObjectMeta)}
			if owner != nil {
				trimmed.OwnerReferences = []metav1.OwnerReference{*owner}
			}
			trimmed.CreationTimestamp = obj.CreationTimestamp
			trimmed.Annotations = only(obj.Annotations, annotationTrimmed)
			trimmed.Spec.IssuerRef = obj.Spec.IssuerRef
			trimmed.Status = obj.Status
			obj, in = trimmed, trimmed
		}
		// Whoever writes one can claim that it is ours, so the size decides as well.
		obj.ManagedFields = nil
		for i := range obj.Status.Conditions {
			if message := &obj.Status.Conditions[i].Message; len(*message) > maxMessage {
				*message = strings.Clone(strings.ToValidUTF8((*message)[:maxMessage], ""))
			}
		}
		if raw, err := json.Marshal(obj); err != nil || len(raw) > maxCertificate {
			trimmed := &cmapi.Certificate{ObjectMeta: identity(&obj.ObjectMeta)}
			trimmed.Annotations = map[string]string{annotationTrimmed: ""}
			return trimmed, err
		}
	case *corev1.Secret:
		// Its entries can be anything, up to 1 MiB of it. An annotation can repeat the key.
		trimmed := &corev1.Secret{ObjectMeta: identity(&obj.ObjectMeta), Type: obj.Type}
		trimmed.CreationTimestamp = obj.CreationTimestamp
		trimmed.Labels = only(obj.Labels, v1alpha1.LabelManaged, v1alpha1.LabelPolicy, v1alpha1.LabelCertificate)
		trimmed.Annotations = only(obj.Annotations,
			v1alpha1.AnnotationCovers, cmapi.CertificateNameKey, cmapi.IssuerNameAnnotationKey)
		for _, key := range []string{corev1.TLSCertKey, corev1.TLSPrivateKeyKey} {
			if value, ok := obj.Data[key]; ok {
				if trimmed.Data == nil {
					trimmed.Data = map[string][]byte{}
				}
				if len(value) > maxPEM {
					value = bytes.Clone(value[:maxPEM+1]) // [SecretSource] sees that it is too large.
				}
				trimmed.Data[key] = value
			}
		}
		return trimmed, nil
	}
	return cache.TransformStripManagedFields()(in)
}

// only returns the entries with these keys. None of them has a long value if it is ours.
func only(in map[string]string, keys ...string) map[string]string {
	var out map[string]string
	for _, key := range keys {
		if value, ok := in[key]; ok && len(value) <= 1024 {
			if out == nil {
				out = map[string]string{}
			}
			out[key] = value
		}
	}
	return out
}

// identity is what the cache and the watches need to tell objects and their versions apart.
func identity(meta *metav1.ObjectMeta) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name: meta.Name, Namespace: meta.Namespace, UID: meta.UID,
		ResourceVersion: meta.ResourceVersion, Generation: meta.Generation,
	}
}

// compact returns the hostnames sorted, each of them once. They share one string, because an
// object can have a hundred thousand.
func compact[T ~string](hosts []T) []T {
	hosts = slices.Clone(hosts)
	slices.Sort(hosts)
	hosts = slices.DeleteFunc(slices.Compact(hosts), func(host T) bool { return host == "" })
	if len(hosts) == 0 {
		return nil
	}
	size := 0
	for _, host := range hosts {
		size += len(host)
	}
	var all strings.Builder
	all.Grow(size)
	for _, host := range hosts {
		all.WriteString(string(host))
	}
	out, rest := make([]T, len(hosts)), all.String()
	for i, host := range hosts {
		out[i], rest = T(rest[:len(host)]), rest[len(host):]
	}
	return out
}
