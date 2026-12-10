package xhttp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/daeuniverse/outbound/netproxy"
)

type Dialer struct {
	next    netproxy.Dialer
	address string
	config  Config
	mu      sync.Mutex
	closed  bool
	entries []*poolEntry
	opening int
	changed chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
}

func NewDialer(next netproxy.Dialer, address string, config Config) (*Dialer, error) {
	if config.url.Host == "" || config.xmux.MaxConnections < 1 {
		return nil, fmt.Errorf("xhttp: config must be created by ParseConfig")
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Dialer{next: next, address: address, config: config, changed: make(chan struct{}), ctx: ctx, cancel: cancel}, nil
}

func (d *Dialer) UnwrapDialer() netproxy.Dialer { return d.next }

func (d *Dialer) DialContext(ctx context.Context, network, _ string) (netproxy.Conn, error) {
	magic, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	if magic.Network != "tcp" {
		return nil, fmt.Errorf("xhttp: %w", netproxy.UnsupportedTunnelTypeError)
	}
	entry, err := d.acquire(ctx, network)
	if err != nil {
		return nil, err
	}
	requestCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	c := newConn(cancel, func() { d.release(entry) })
	stop := context.AfterFunc(ctx, cancel)
	stopPool := context.AfterFunc(d.ctx, cancel)
	requestURL := d.config.url
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, requestURL.String(), c.body)
	if err != nil {
		stop()
		stopPool()
		_ = c.Close()
		return nil, err
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/grpc")
	requestURL.RawQuery = "x_padding=" + strings.Repeat("X", (Range{100, 1000}).pick())
	req.Header.Set("Referer", requestURL.String())
	resp, err := entry.client.RoundTrip(req)
	if err == nil {
		c.response = resp.Body
		if resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("xhttp: HTTP status %d", resp.StatusCode)
		}
	}
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if !stopPool() || d.ctx.Err() != nil {
		err = net.ErrClosed
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	go c.receive()
	return c, nil
}

// Close stops admission and drains live leases. It never closes the borrowed next dialer.
func (d *Dialer) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	d.cancel()
	for _, entry := range d.entries {
		entry.retired = true
		if entry.timer != nil {
			entry.timer.Stop()
		}
	}
	d.prune()
	d.notify()
	return nil
}

func (d *Dialer) notify() {
	close(d.changed)
	d.changed = make(chan struct{})
}

var _ netproxy.Conn = (*Conn)(nil)
var _ netproxy.Dialer = (*Dialer)(nil)
