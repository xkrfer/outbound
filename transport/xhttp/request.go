package xhttp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

// The lease covers the entire HTTP request, including its response body.
type responseBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
	request io.Closer
}

func (b *responseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

func (b *responseBody) abort() {
	if b.request != nil {
		_ = b.request.Close()
	}
	_ = b.Close()
}

func (d *Dialer) request(ctx context.Context, network, method, session, sequence string, body io.Reader) (*responseBody, error) {
	requestURL := d.config.url
	req, err := http.NewRequestWithContext(ctx, method, requestURL.String(), body)
	if err != nil {
		return nil, err
	}
	requestURL.RawQuery = "x_padding=" + strings.Repeat("X", (Range{100, 1000}).pick())
	req.Header.Set("Referer", requestURL.String())
	if session != "" {
		req.URL.Path += session
	}
	if sequence != "" {
		req.URL.Path += "/" + sequence
	}
	if body != nil && sequence == "" {
		req.ContentLength = -1
		req.Header.Set("Content-Type", "application/grpc")
	}
	// Never replay a request whose delivery is ambiguous.
	req.GetBody = nil
	role := sharedPool
	if d.config.splitPool {
		role = uploadPool
		if method == http.MethodGet {
			role = downloadPool
		}
	}
	entry, err := d.acquire(ctx, network, role)
	if err != nil {
		return nil, err
	}
	var pending atomic.Int32
	pending.Store(1)
	release := func() {
		if pending.Add(-1) == 0 {
			d.release(entry)
		}
	}
	if req.Body != nil {
		pending.Add(1)
		req.Body = &responseBody{ReadCloser: req.Body, release: release}
	}
	resp, err := entry.client.RoundTrip(req)
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		release()
		return nil, err
	}
	b := &responseBody{ReadCloser: resp.Body, release: release, request: req.Body}
	if resp.StatusCode != http.StatusOK {
		b.abort()
		return nil, fmt.Errorf("xhttp: %s HTTP status %d", method, resp.StatusCode)
	}
	return b, nil
}
