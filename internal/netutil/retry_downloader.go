package netutil

import (
	"context"
	"errors"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

// RetryDownloader decorates a Downloader with proxy retry logic.
type RetryDownloader struct {
	Direct Downloader
	// ProxyAttemptTimeout caps each proxy retry attempt duration.
	// If <= 0, it falls back to DirectDownloader's dynamic timeout when available,
	// otherwise 30s.
	ProxyAttemptTimeout time.Duration
	NodePicker          func(target string) (node.Hash, error)
	ProxyFetch          func(ctx context.Context, hash node.Hash, url string) ([]byte, error)
	// ProxyFetchWithUserAgent is the User-Agent-aware variant of ProxyFetch.
	// When set it is preferred, so a per-subscription User-Agent survives proxy
	// retries instead of degrading to the global default.
	ProxyFetchWithUserAgent func(ctx context.Context, hash node.Hash, url, userAgent string) ([]byte, error)
}

// Download attempts direct download first, then falls back to proxy retries.
func (r *RetryDownloader) Download(ctx context.Context, url string) ([]byte, error) {
	return r.DownloadWithUserAgent(ctx, url, "")
}

// DownloadWithUserAgent is Download with a per-request User-Agent override.
// The override applies to both the direct attempt and proxy retries; an empty
// userAgent keeps each layer's default behavior.
func (r *RetryDownloader) DownloadWithUserAgent(ctx context.Context, url, userAgent string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	body, err := r.directDownload(ctx, url, userAgent)
	if err == nil {
		return body, nil
	}

	if !shouldRetryViaProxy(err) {
		return nil, err
	}

	if r.NodePicker == nil || (r.ProxyFetch == nil && r.ProxyFetchWithUserAgent == nil) {
		return nil, err
	}

	// Respect caller cancellation/deadline: don't extend lifecycle beyond caller ctx.
	if ctx.Err() != nil {
		return nil, err
	}

	attemptTimeout := r.proxyAttemptTimeout()

	// Retry 2 times with random proxy nodes.
	for i := 0; i < 2; i++ {
		if ctx.Err() != nil {
			return nil, err
		}

		hash, pickErr := r.NodePicker(url)
		if pickErr != nil {
			continue
		}

		attemptCtx := ctx
		cancel := func() {}
		if attemptTimeout > 0 {
			attemptCtx, cancel = context.WithTimeout(ctx, attemptTimeout)
		}
		body, fetchErr := r.proxyFetch(attemptCtx, hash, url, userAgent)
		cancel()
		if fetchErr == nil {
			return body, nil
		}
	}

	return nil, err
}

// directDownload forwards the User-Agent when the wrapped downloader supports
// per-request overrides.
func (r *RetryDownloader) directDownload(ctx context.Context, url, userAgent string) ([]byte, error) {
	if userAgent != "" {
		if d, ok := r.Direct.(UserAgentDownloader); ok {
			return d.DownloadWithUserAgent(ctx, url, userAgent)
		}
	}
	return r.Direct.Download(ctx, url)
}

func (r *RetryDownloader) proxyFetch(ctx context.Context, hash node.Hash, url, userAgent string) ([]byte, error) {
	if r.ProxyFetchWithUserAgent != nil {
		return r.ProxyFetchWithUserAgent(ctx, hash, url, userAgent)
	}
	return r.ProxyFetch(ctx, hash, url)
}

func shouldRetryViaProxy(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}

	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		return shouldRetryHTTPStatusCode(statusErr.StatusCode)
	}

	var nonRetryable *NonRetryableError
	return !errors.As(err, &nonRetryable)
}

func shouldRetryHTTPStatusCode(statusCode int) bool {
	switch statusCode {
	case 403, 429, 500, 502, 503, 504:
		return true
	default:
		return false
	}
}

func (r *RetryDownloader) proxyAttemptTimeout() time.Duration {
	if r.ProxyAttemptTimeout > 0 {
		return r.ProxyAttemptTimeout
	}
	if direct, ok := r.Direct.(*DirectDownloader); ok && direct != nil {
		timeout := direct.currentTimeout()
		if timeout > 0 {
			return timeout
		}
	}
	return 30 * time.Second
}
