package netutil

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

type downloaderFunc func(ctx context.Context, url string) ([]byte, error)

func (f downloaderFunc) Download(ctx context.Context, url string) ([]byte, error) {
	return f(ctx, url)
}

func TestRetryDownloader_RetryOnSelectedHTTPStatusError(t *testing.T) {
	retryableStatusCodes := []int{403, 429, 500, 502, 503, 504}

	for _, statusCode := range retryableStatusCodes {
		t.Run(strconv.Itoa(statusCode), func(t *testing.T) {
			var pickerCalls, proxyCalls int

			r := &RetryDownloader{
				Direct: downloaderFunc(func(_ context.Context, url string) ([]byte, error) {
					return nil, &HTTPStatusError{StatusCode: statusCode, URL: url}
				}),
				NodePicker: func(_ string) (node.Hash, error) {
					pickerCalls++
					return node.HashFromRawOptions([]byte(`{"id":"retry-node"}`)), nil
				},
				ProxyFetch: func(_ context.Context, _ node.Hash, _ string) ([]byte, error) {
					proxyCalls++
					return []byte("proxy"), nil
				},
			}

			body, err := r.Download(context.Background(), "https://example.com")
			if err != nil {
				t.Fatalf("expected proxy retry success, got %v", err)
			}
			if string(body) != "proxy" {
				t.Fatalf("unexpected body %q", string(body))
			}
			if pickerCalls != 1 || proxyCalls != 1 {
				t.Fatalf("expected single successful retry, got picker=%d proxy=%d", pickerCalls, proxyCalls)
			}
		})
	}
}

func TestRetryDownloader_NoRetryOnNonRetryableHTTPStatusError(t *testing.T) {
	var pickerCalls, proxyCalls int

	r := &RetryDownloader{
		Direct: downloaderFunc(func(_ context.Context, url string) ([]byte, error) {
			return nil, &HTTPStatusError{StatusCode: 404, URL: url}
		}),
		NodePicker: func(_ string) (node.Hash, error) {
			pickerCalls++
			return node.Zero, nil
		},
		ProxyFetch: func(_ context.Context, _ node.Hash, _ string) ([]byte, error) {
			proxyCalls++
			return []byte("proxy"), nil
		},
	}

	_, err := r.Download(context.Background(), "https://example.com")
	if err == nil {
		t.Fatal("expected direct error")
	}
	if pickerCalls != 0 || proxyCalls != 0 {
		t.Fatalf("expected no proxy retry, got picker=%d proxy=%d", pickerCalls, proxyCalls)
	}
}

func TestRetryDownloader_NoRetryOnNonRetryableError(t *testing.T) {
	var pickerCalls, proxyCalls int
	inner := errors.New("bad url")

	r := &RetryDownloader{
		Direct: downloaderFunc(func(_ context.Context, _ string) ([]byte, error) {
			return nil, &NonRetryableError{Err: inner}
		}),
		NodePicker: func(_ string) (node.Hash, error) {
			pickerCalls++
			return node.Zero, nil
		},
		ProxyFetch: func(_ context.Context, _ node.Hash, _ string) ([]byte, error) {
			proxyCalls++
			return []byte("proxy"), nil
		},
	}

	_, err := r.Download(context.Background(), "::::")
	if err == nil {
		t.Fatal("expected direct error")
	}
	if !errors.Is(err, inner) {
		t.Fatalf("expected wrapped inner error, got: %v", err)
	}
	if pickerCalls != 0 || proxyCalls != 0 {
		t.Fatalf("expected no proxy retry, got picker=%d proxy=%d", pickerCalls, proxyCalls)
	}
}

func TestRetryDownloader_RetryOnNetworkError(t *testing.T) {
	var pickerCalls, proxyCalls int

	r := &RetryDownloader{
		Direct: downloaderFunc(func(_ context.Context, _ string) ([]byte, error) {
			return nil, context.DeadlineExceeded
		}),
		NodePicker: func(_ string) (node.Hash, error) {
			pickerCalls++
			return node.HashFromRawOptions([]byte(`{"id":"retry-node"}`)), nil
		},
		ProxyFetch: func(_ context.Context, _ node.Hash, _ string) ([]byte, error) {
			proxyCalls++
			return []byte("via-proxy"), nil
		},
	}

	body, err := r.Download(context.Background(), "https://example.com")
	if err != nil {
		t.Fatalf("expected proxy retry success, got %v", err)
	}
	if string(body) != "via-proxy" {
		t.Fatalf("unexpected body %q", string(body))
	}
	if pickerCalls != 1 || proxyCalls != 1 {
		t.Fatalf("expected single successful retry, got picker=%d proxy=%d", pickerCalls, proxyCalls)
	}
}

func TestRetryDownloader_NoRetryWhenContextDone(t *testing.T) {
	var pickerCalls int
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r := &RetryDownloader{
		Direct: downloaderFunc(func(_ context.Context, _ string) ([]byte, error) {
			return nil, context.Canceled
		}),
		NodePicker: func(_ string) (node.Hash, error) {
			pickerCalls++
			return node.Zero, nil
		},
	}

	_, err := r.Download(ctx, "https://example.com")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled, got %v", err)
	}
	if pickerCalls != 0 {
		t.Fatalf("expected no retry when context is done, got picker calls=%d", pickerCalls)
	}
}

func TestRetryDownloader_ProxyRetriesExhaustedReturnsDirectError(t *testing.T) {
	var pickerCalls, proxyCalls int
	directErr := context.DeadlineExceeded

	r := &RetryDownloader{
		Direct: downloaderFunc(func(_ context.Context, _ string) ([]byte, error) {
			return nil, directErr
		}),
		NodePicker: func(_ string) (node.Hash, error) {
			pickerCalls++
			return node.HashFromRawOptions([]byte(`{"id":"retry-node"}`)), nil
		},
		ProxyFetch: func(_ context.Context, _ node.Hash, _ string) ([]byte, error) {
			proxyCalls++
			return nil, errors.New("proxy failed")
		},
	}

	_, err := r.Download(context.Background(), "https://example.com")
	if !errors.Is(err, directErr) {
		t.Fatalf("expected original direct error, got %v", err)
	}
	if pickerCalls != 2 {
		t.Fatalf("expected 2 picker attempts, got %d", pickerCalls)
	}
	if proxyCalls != 2 {
		t.Fatalf("expected 2 proxy fetch attempts, got %d", proxyCalls)
	}
}

func TestRetryDownloader_NoRetryWhenCallerDeadlineExceeded(t *testing.T) {
	var pickerCalls, proxyCalls int

	r := &RetryDownloader{
		Direct: downloaderFunc(func(ctx context.Context, _ string) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}),
		ProxyAttemptTimeout: 100 * time.Millisecond,
		NodePicker: func(_ string) (node.Hash, error) {
			pickerCalls++
			return node.HashFromRawOptions([]byte(`{"id":"retry-node-deadline"}`)), nil
		},
		ProxyFetch: func(ctx context.Context, _ node.Hash, _ string) ([]byte, error) {
			proxyCalls++
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return []byte("via-proxy"), nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	_, err := r.Download(ctx, "https://example.com")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	if pickerCalls != 0 || proxyCalls != 0 {
		t.Fatalf("expected no proxy retry after caller deadline, got picker=%d proxy=%d", pickerCalls, proxyCalls)
	}
}

func TestRetryDownloader_ProxyAttemptTimeoutStillApplies(t *testing.T) {
	var pickerCalls, proxyCalls int

	r := &RetryDownloader{
		Direct: downloaderFunc(func(_ context.Context, _ string) ([]byte, error) {
			return nil, context.DeadlineExceeded
		}),
		ProxyAttemptTimeout: 20 * time.Millisecond,
		NodePicker: func(_ string) (node.Hash, error) {
			pickerCalls++
			return node.HashFromRawOptions([]byte(`{"id":"retry-node-attempt-timeout"}`)), nil
		},
		ProxyFetch: func(ctx context.Context, _ node.Hash, _ string) ([]byte, error) {
			proxyCalls++
			if _, ok := ctx.Deadline(); !ok {
				return nil, errors.New("missing per-attempt deadline")
			}
			if proxyCalls == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return []byte("via-proxy"), nil
		},
	}

	body, err := r.Download(context.Background(), "https://example.com")
	if err != nil {
		t.Fatalf("expected proxy retry success, got %v", err)
	}
	if string(body) != "via-proxy" {
		t.Fatalf("unexpected body %q", string(body))
	}
	if pickerCalls != 2 || proxyCalls != 2 {
		t.Fatalf("expected two timed attempts, got picker=%d proxy=%d", pickerCalls, proxyCalls)
	}
}

// The production subscription path wraps DirectDownloader in RetryDownloader.
// Before this test existed, the decorator did not implement
// UserAgentDownloader, so per-subscription UA silently degraded to the global
// default. Keep these cases to lock the behavior down.

func TestRetryDownloader_DownloadWithUserAgent_DirectPath(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("User-Agent"))
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	direct := NewDirectDownloader(
		func() time.Duration { return time.Second },
		func() string { return "global-ua" },
	)
	r := &RetryDownloader{Direct: direct}

	if _, err := r.DownloadWithUserAgent(context.Background(), srv.URL, "sub-ua"); err != nil {
		t.Fatalf("download with ua: %v", err)
	}
	if len(got) != 1 || got[0] != "sub-ua" {
		t.Fatalf("user-agent: got %v, want [sub-ua]", got)
	}

	// Empty override must fall back to the downloader's default.
	if _, err := r.DownloadWithUserAgent(context.Background(), srv.URL, ""); err != nil {
		t.Fatalf("download with empty ua: %v", err)
	}
	if len(got) != 2 || got[1] != "global-ua" {
		t.Fatalf("fallback user-agent: got %v", got)
	}
}

func TestRetryDownloader_DownloadWithUserAgent_ProxyRetryKeepsUA(t *testing.T) {
	var gotUA string
	r := &RetryDownloader{
		Direct: downloaderFunc(func(_ context.Context, url string) ([]byte, error) {
			return nil, &HTTPStatusError{StatusCode: http.StatusServiceUnavailable, URL: url}
		}),
		NodePicker: func(_ string) (node.Hash, error) {
			return node.HashFromRawOptions([]byte(`{"id":"ua-retry-node"}`)), nil
		},
		ProxyFetchWithUserAgent: func(_ context.Context, _ node.Hash, _ string, userAgent string) ([]byte, error) {
			gotUA = userAgent
			return []byte("proxy-body"), nil
		},
	}

	body, err := r.DownloadWithUserAgent(context.Background(), "https://example.com/sub", "clash-verge/v2.0")
	if err != nil {
		t.Fatalf("proxy retry: %v", err)
	}
	if string(body) != "proxy-body" {
		t.Fatalf("body: got %q", body)
	}
	if gotUA != "clash-verge/v2.0" {
		t.Fatalf("proxy retry user-agent: got %q, want clash-verge/v2.0", gotUA)
	}
}

func TestRetryDownloader_LegacyProxyFetchStillWorks(t *testing.T) {
	called := false
	r := &RetryDownloader{
		Direct: downloaderFunc(func(_ context.Context, url string) ([]byte, error) {
			return nil, &HTTPStatusError{StatusCode: http.StatusBadGateway, URL: url}
		}),
		NodePicker: func(_ string) (node.Hash, error) {
			return node.HashFromRawOptions([]byte(`{"id":"legacy-node"}`)), nil
		},
		ProxyFetch: func(_ context.Context, _ node.Hash, _ string) ([]byte, error) {
			called = true
			return []byte("legacy"), nil
		},
	}

	body, err := r.DownloadWithUserAgent(context.Background(), "https://example.com", "ignored-ua")
	if err != nil {
		t.Fatalf("legacy proxy fetch: %v", err)
	}
	if !called || string(body) != "legacy" {
		t.Fatalf("legacy ProxyFetch not used: called=%v body=%q", called, body)
	}
}
