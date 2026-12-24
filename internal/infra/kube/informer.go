package kube

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/pager"
)

const (
	// largestPage is how many objects a list asks for at once, as long as they are small. With
	// fewer, the list takes too long in a large cluster, and the operator would not get ready.
	largestPage = 500
	// smallestPage is for large ones. Each can have more than 1 MiB.
	smallestPage = 10
	// maxPage is how many bytes a page may have. [LimitPages] refuses it if there are more.
	maxPage = 4 << 20
)

// NewInformer makes the informers of the cache. A new API server streams the objects that are
// there, and the cache trims one after the other. An older one sends a list, and without pages
// all of it would be in memory before anything is trimmed.
func NewInformer(
	source cache.ListerWatcher, example runtime.Object, resync time.Duration, indexers cache.Indexers,
) cache.SharedIndexInformer {
	from := cache.ToListerWatcherWithContext(source)
	return cache.NewSharedIndexInformer(&cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			size := int64(largestPage)
			pages := pager.New(func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
				for {
					options.Limit = size
					page, err := from.ListWithContext(ctx, options)
					if apierrors.IsRequestEntityTooLargeError(err) && size > smallestPage {
						size = max(size/10, smallestPage)
						continue
					}
					if err != nil {
						return nil, err
					}
					size = min(size*2, largestPage)
					return page, meta.EachListItem(page, trimInPlace)
				}
			})
			// If a page comes too late, the informer starts the list again.
			pages.FullListIfExpired = false
			// The API server ignores the limit if the list may be an old one.
			options.ResourceVersion, options.ResourceVersionMatch = "", ""
			list, _, err := pages.ListWithAlloc(ctx, options)
			return list, err
		},
		WatchFuncWithContext: from.WatchWithContext,
	}, example, resync, indexers)
}

// LimitPages makes the client refuse a page of a list that is too large, before anything decodes
// it. [NewInformer] then asks for a smaller one. The smallest page always gets through.
func LimitPages(next http.RoundTripper) http.RoundTripper {
	return roundTripper(func(req *http.Request) (*http.Response, error) {
		resp, err := next.RoundTrip(req)
		if err != nil || resp.StatusCode != http.StatusOK || req.Method != http.MethodGet {
			return resp, err
		}
		if limit, err := strconv.Atoi(req.URL.Query().Get("limit")); err != nil || limit <= smallestPage {
			return resp, nil
		}
		page, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
		if err != nil {
			_ = resp.Body.Close()
			return nil, err
		}
		if err := resp.Body.Close(); err != nil {
			return nil, err
		}
		if len(page) > maxPage {
			resp.StatusCode, resp.Status = http.StatusRequestEntityTooLarge, "413 Request Entity Too Large"
			resp.Header = http.Header{"Content-Type": {"text/plain"}}
			page = []byte("this page of the list is too large")
		}
		resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(page)), int64(len(page))
		return resp, nil
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func trimInPlace(obj runtime.Object) error {
	trimmed, err := Trim(obj)
	if err != nil {
		return err
	}
	reflect.ValueOf(obj).Elem().Set(reflect.ValueOf(trimmed).Elem())
	return nil
}
