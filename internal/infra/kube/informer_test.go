package kube_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"

	"github.com/VileEnd/keyvault_certOperator/internal/infra/kube"
)

// A page with too much in it is not read to the end. Nothing else changes.
func TestLimitPages(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		size, _ := strconv.Atoi(req.URL.Query().Get("size"))
		_, _ = w.Write(bytes.Repeat([]byte("x"), size))
	}))
	defer server.Close()
	httpClient := &http.Client{Transport: kube.LimitPages(http.DefaultTransport)}
	for query, want := range map[string]int{
		"size=4194304&limit=500": http.StatusOK,
		"size=4194305&limit=500": http.StatusRequestEntityTooLarge,
		"size=4194305&limit=11":  http.StatusRequestEntityTooLarge,
		"size=4194305&limit=10":  http.StatusOK,
		"size=4194305":           http.StatusOK,
	} {
		resp, err := httpClient.Get(server.URL + "?" + query)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		if err := errors.Join(err, resp.Body.Close()); err != nil {
			t.Fatal(err)
		}
		if size, _ := strconv.Atoi(resp.Request.URL.Query().Get("size")); resp.StatusCode != want || want == http.StatusOK && len(body) != size {
			t.Errorf("%s: %s with %d bytes, want %d", query, resp.Status, len(body), want)
		}
	}
}

// An old API server does not stream the objects. It sends as many at once as the limit says, but
// all of them if the list may be an old one.
func TestNewInformerReadsPages(t *testing.T) {
	t.Parallel()
	const count, large = 10_000, 100 // The first ones are large.
	calls := 0
	source := &cache.ListWatch{
		ListWithContextFunc: func(_ context.Context, options metav1.ListOptions) (runtime.Object, error) {
			if options.Limit == 0 || options.ResourceVersion != "" {
				return nil, fmt.Errorf("all objects at once: %+v", options)
			}
			calls++
			first := 0
			if options.Continue != "" {
				first, _ = strconv.Atoi(options.Continue)
			}
			last := min(first+int(options.Limit), count)
			if last-first > 10 && first < large {
				return nil, apierrors.NewRequestEntityTooLargeError("")
			}
			page := &networkingv1.IngressList{ListMeta: metav1.ListMeta{ResourceVersion: "7"}}
			for i := first; i < last; i++ {
				page.Items = append(page.Items, networkingv1.Ingress{
					ObjectMeta: full(fmt.Sprintf("web-%d", i)),
					Spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{{
						Host:             fmt.Sprintf("web-%d.x.com", i),
						IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{}},
					}}},
				})
			}
			if last < count {
				page.Continue = strconv.Itoa(last)
			}
			return page, nil
		},
		WatchFuncWithContext: func(_ context.Context, options metav1.ListOptions) (watch.Interface, error) {
			if options.SendInitialEvents != nil {
				return nil, apierrors.NewInvalid(networkingv1.SchemeGroupVersion.WithKind("ListOptions").GroupKind(), "", nil)
			}
			if options.ResourceVersion != "7" {
				return nil, errors.New("the watch does not begin where the list ended")
			}
			return watch.NewFake(), nil
		},
	}
	informer := kube.NewInformer(source, &networkingv1.Ingress{}, 0, cache.Indexers{})
	go informer.RunWithContext(t.Context())
	if !cache.WaitForCacheSync(t.Context().Done(), informer.HasSynced) {
		t.Fatal("it does not get ready")
	}
	found := map[string]bool{}
	for _, obj := range informer.GetStore().List() {
		ingress := obj.(*networkingv1.Ingress)
		if len(ingress.Spec.Rules) > 0 || len(ingress.Spec.TLS) != 1 {
			t.Fatalf("not trimmed: %+v", ingress)
		}
		found[ingress.Spec.TLS[0].Hosts[0]] = true
	}
	if len(found) != count {
		t.Errorf("it has %d objects, want %d", len(found), count)
	}
	// With hundreds of requests, a large cluster would take too long.
	if calls > 60 {
		t.Errorf("%d requests for %d objects", calls, count)
	}
}
