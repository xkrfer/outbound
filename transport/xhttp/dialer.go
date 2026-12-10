package xhttp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/daeuniverse/outbound/netproxy"
)

type Dialer struct {
	next                netproxy.Dialer
	address             string
	config              Config
	mu                  sync.Mutex
	closed              bool
	physicalConnections []*poolEntry
	opening             [3]int
	sessions            int
	changed             chan struct{}
	ctx                 context.Context
	cancel              context.CancelFunc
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
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	d.sessions++
	d.mu.Unlock()
	requestCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	c := newConn(cancel)
	c.release = d.endSession
	stop := context.AfterFunc(ctx, cancel)
	stopPool := context.AfterFunc(d.ctx, cancel)
	var upload *responseBody
	var session string
	if d.config.mode == StreamOne {
		c.response, err = d.request(requestCtx, network, http.MethodPost, "", "", c.body)
	} else {
		var id [16]byte
		_, err = rand.Read(id[:])
		if err == nil {
			session = hex.EncodeToString(id[:])
			c.response, err = d.request(requestCtx, network, http.MethodGet, session, "", nil)
			if err == nil && d.config.mode == StreamUp {
				upload, err = d.request(requestCtx, network, http.MethodPost, session, "", c.body)
			}
		}
	}
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if !stopPool() || d.ctx.Err() != nil {
		err = net.ErrClosed
	}
	if err != nil {
		if upload != nil {
			upload.abort()
		}
		_ = c.Close()
		return nil, err
	}
	go c.receive(d.config.mode != StreamOne)
	if upload != nil {
		c.uploadResponse = upload
		go func() {
			_, err := io.Copy(io.Discard, upload)
			upload.abort()
			_ = c.body.Close()
			if err != nil && requestCtx.Err() == nil {
				c.fail(err)
			}
		}()
	}
	if d.config.mode == PacketUp {
		go d.sendPackets(requestCtx, network, session, c)
	}
	return c, nil
}

func (d *Dialer) endSession() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sessions--
	d.prune()
	d.notify()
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
	for _, entry := range d.physicalConnections {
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
