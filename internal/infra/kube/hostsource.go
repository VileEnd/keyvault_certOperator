package kube

import (
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// HostSource implements app.HostSource by enumerating the hostnames the cluster
// routes, from Ingress, Gateway API Gateway listeners and HTTPRoutes.
type HostSource struct {
	Reader client.Reader

	// IncludeIngress enables discovery from networking.k8s.io Ingresses.
	IncludeIngress bool
	// IncludeHTTPRoutes enables discovery from Gateway API HTTPRoutes. It is set
	// only when the Gateway API CRDs were present at startup, because
	// controller-runtime cannot start an informer for an unknown type.
	IncludeHTTPRoutes bool
	// IncludeGateways enables discovery from Gateway listener hostnames, under
	// the same startup constraint as IncludeHTTPRoutes.
	IncludeGateways bool
	// NamespaceSelector narrows discovery. Nil means every namespace.
	NamespaceSelector labels.Selector
}

// Hosts returns the deduplicated, sorted set of hostnames routed by the cluster, and the
// Ingresses that [Trim] left some of them out of.
//
// Both Ingress rule hosts and the hosts named in its TLS blocks are collected:
// a rule host is what actually gets routed, while a TLS host records an intent
// to terminate TLS for it, and either is a reason to want a certificate.
//
// Gateway API contributes from two places, and needs both. An HTTPRoute states
// its own hostnames only when it wants to narrow what its listener already
// allows; leaving spec.hostnames empty inherits the listener's, which is the
// usual shape when a single wildcard listener fronts many routes. Reading
// routes alone would therefore find nothing at all in that arrangement, so the
// listener hostnames are collected directly. Doing it this way also means a
// listener declared before any route is attached is still discovered, and it
// avoids resolving parentRefs -- an inherited hostname is by definition one the
// listener already contributed.
func (h *HostSource) Hosts(ctx context.Context) (hosts, tooLarge []string, err error) {
	allowed, err := h.allowedNamespaces(ctx)
	if err != nil {
		return nil, nil, err
	}

	// Nothing here changes an object, so there is no need for a copy of every route.
	shared := client.UnsafeDisableDeepCopy
	var found [][]string

	if h.IncludeIngress {
		var list networkingv1.IngressList
		if err := h.Reader.List(ctx, &list, shared); err != nil {
			return nil, nil, fmt.Errorf("listing ingresses: %w", err)
		}
		for i := range list.Items {
			ingress := &list.Items[i]
			if !inNamespace(allowed, ingress.Namespace) {
				continue
			}
			if _, ok := ingress.Annotations[annotationTrimmed]; ok {
				tooLarge = append(tooLarge, "Ingress "+ingress.Namespace+"/"+ingress.Name)
			}
			for _, rule := range ingress.Spec.Rules {
				found = append(found, []string{rule.Host})
			}
			for _, tls := range ingress.Spec.TLS {
				found = append(found, tls.Hosts)
			}
		}
	}

	if h.IncludeHTTPRoutes {
		var list gatewayv1.HTTPRouteList
		if err := h.Reader.List(ctx, &list, shared); err != nil {
			return nil, nil, fmt.Errorf("listing httproutes: %w", err)
		}
		for i := range list.Items {
			route := &list.Items[i]
			if !inNamespace(allowed, route.Namespace) {
				continue
			}
			hosts := make([]string, 0, len(route.Spec.Hostnames))
			for _, hostname := range route.Spec.Hostnames {
				hosts = append(hosts, string(hostname))
			}
			found = append(found, hosts)
		}
	}

	if h.IncludeGateways {
		var list gatewayv1.GatewayList
		if err := h.Reader.List(ctx, &list, shared); err != nil {
			return nil, nil, fmt.Errorf("listing gateways: %w", err)
		}
		for i := range list.Items {
			gateway := &list.Items[i]
			if !inNamespace(allowed, gateway.Namespace) {
				continue
			}
			for _, listener := range gateway.Spec.Listeners {
				// A listener with no hostname matches everything the gateway
				// receives. There is no concrete name to derive a certificate
				// from, so it contributes nothing rather than a guess.
				if listener.Hostname == nil {
					continue
				}
				found = append(found, []string{string(*listener.Hostname)})
			}
		}
	}

	// Sorted so the resulting plan is stable; an unstable plan would churn
	// Certificate resources and mint pointless Key Vault versions.
	hosts = slices.Concat(found...)
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	if len(hosts) > 0 && hosts[0] == "" {
		hosts = hosts[1:]
	}
	slices.Sort(tooLarge)
	return hosts, tooLarge, nil
}

// allowedNamespaces resolves the namespace selector to a set of names, or nil
// when every namespace is in scope.
func (h *HostSource) allowedNamespaces(ctx context.Context) (map[string]struct{}, error) {
	if h.NamespaceSelector == nil || h.NamespaceSelector.Empty() {
		return nil, nil
	}
	var list corev1.NamespaceList
	if err := h.Reader.List(ctx, &list, client.MatchingLabelsSelector{Selector: h.NamespaceSelector}, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("listing namespaces: %w", err)
	}
	allowed := make(map[string]struct{}, len(list.Items))
	for i := range list.Items {
		allowed[list.Items[i].Name] = struct{}{}
	}
	return allowed, nil
}

func inNamespace(allowed map[string]struct{}, namespace string) bool {
	if allowed == nil {
		return true
	}
	_, ok := allowed[namespace]
	return ok
}

// SelectorFrom converts an API label selector into a labels.Selector.
func SelectorFrom(selector *metav1.LabelSelector) (labels.Selector, error) {
	if selector == nil {
		return nil, nil
	}
	parsed, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil {
		return nil, fmt.Errorf("parsing namespace selector: %w", err)
	}
	return parsed, nil
}
