package xhttp

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/transport/tls"
	"golang.org/x/net/http2"
)

type poolEntry struct {
	client    *http2.ClientConn
	network   string
	active    int
	remaining int
	retired   bool
	expires   time.Time
	timer     *time.Timer
}

// Retired connections count against the physical bound until their leases drain.
// This preserves Xray's no-new-requests retirement without aborting siblings.
func (d *Dialer) prune() {
	kept := d.entries[:0]
	for _, e := range d.entries {
		if e.remaining == 0 || (!e.expires.IsZero() && !time.Now().Before(e.expires)) || e.client.State().Closed || e.client.State().Closing {
			e.retired = true
		}
		if e.retired && e.active == 0 {
			if e.timer != nil {
				e.timer.Stop()
			}
			_ = e.client.Close()
		} else {
			kept = append(kept, e)
		}
	}
	d.entries = kept
}

func (d *Dialer) acquire(ctx context.Context, network string) (*poolEntry, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return nil, net.ErrClosed
		}
		d.prune()
		var eligible []*poolEntry
		for _, e := range d.entries {
			// StrictMaxConcurrentStreams keeps saturated connections eligible;
			// RoundTrip waits on HTTP/2 capacity changes with request cancellation.
			if e.network == network && !e.retired && e.client.CanTakeNewRequest() {
				eligible = append(eligible, e)
			}
		}
		if len(d.entries)+d.opening < d.config.xmux.MaxConnections {
			d.opening++
			d.mu.Unlock()
			e, err := d.open(ctx, network)
			d.mu.Lock()
			d.opening--
			if d.closed && err == nil {
				_ = e.client.Close()
				err = net.ErrClosed
			}
			if err == nil {
				d.entries = append(d.entries, e)
				if !e.expires.IsZero() {
					e.timer = time.AfterFunc(time.Until(e.expires), func() {
						d.mu.Lock()
						e.retired = true
						d.prune()
						d.notify()
						d.mu.Unlock()
					})
				}
				d.lease(e)
			}
			d.notify()
			d.mu.Unlock()
			return e, err
		}
		if len(eligible) > 0 {
			e := eligible[rand.IntN(len(eligible))]
			d.lease(e)
			d.mu.Unlock()
			return e, nil
		}
		// An idle connection for a different magic network cannot satisfy this dial.
		removed := false
		for _, e := range d.entries {
			if e.active == 0 {
				e.retired = true
				removed = true
			}
		}
		if removed {
			d.prune()
			d.mu.Unlock()
			continue
		}
		changed := d.changed
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

func (d *Dialer) lease(e *poolEntry) {
	e.active++
	if e.remaining > 0 {
		e.remaining--
	}
}

func (d *Dialer) release(e *poolEntry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e.active--
	d.prune()
	d.notify()
}

func (d *Dialer) open(ctx context.Context, network string) (*poolEntry, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopPool := context.AfterFunc(d.ctx, cancel)
	defer stopPool()
	c, err := d.next.DialContext(ctx, network, d.address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	err = tls.RequireHTTP2(c)
	if err != nil {
		err = fmt.Errorf("xhttp: %w", err)
	}
	var client *http2.ClientConn
	if err == nil {
		transport := &http2.Transport{DisableCompression: true, StrictMaxConcurrentStreams: true}
		client, err = transport.NewClientConn(&netproxy.FakeNetConn{Conn: c})
	}
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	e := &poolEntry{client: client, network: network, remaining: -1}
	if n := d.config.xmux.HMaxRequestTimes.pick(); n > 0 {
		e.remaining = n
	}
	if n := d.config.xmux.HMaxReusableSecs.pick(); n > 0 {
		e.expires = time.Now().Add(time.Duration(n) * time.Second)
	}
	return e, nil
}
