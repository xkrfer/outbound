package xhttp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/net/http2"
)

// capacityPeer controls the frames that release stream capacity. In particular,
// it withholds reset PING acknowledgments while continuing to serve siblings.
type capacityPeer struct {
	mu       sync.Mutex
	framer   *http2.Framer
	requests chan uint32
	resets   chan uint32
	pings    chan [8]byte
}

func (p *capacityPeer) write(fn func(*http2.Framer) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return fn(p.framer)
}

func (p *capacityPeer) serve(c *tls.Conn) {
	defer c.Close()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	if err := p.write(func(f *http2.Framer) error {
		return f.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 2})
	}); err != nil {
		return
	}
	for {
		frame, err := p.framer.ReadFrame()
		if err != nil {
			return
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				err = p.write(func(w *http2.Framer) error { return w.WriteSettingsAck() })
			}
		case *http2.HeadersFrame:
			p.requests <- f.StreamID
			err = p.write(func(w *http2.Framer) error {
				// HPACK static-table entry 8 is :status 200.
				return w.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, EndHeaders: true, BlockFragment: []byte{0x88}})
			})
		case *http2.DataFrame:
			err = p.write(func(w *http2.Framer) error {
				if len(f.Data()) > 0 {
					if err := w.WriteWindowUpdate(0, uint32(len(f.Data()))); err != nil {
						return err
					}
					if err := w.WriteWindowUpdate(f.StreamID, uint32(len(f.Data()))); err != nil {
						return err
					}
				}
				return w.WriteData(f.StreamID, f.StreamEnded(), f.Data())
			})
		case *http2.RSTStreamFrame:
			p.resets <- f.StreamID
		case *http2.PingFrame:
			if !f.IsAck() {
				p.pings <- f.Data
			}
		}
		if err != nil {
			return
		}
	}
}

func capacityFixture(t *testing.T) (*Dialer, *secureDialer, <-chan *capacityPeer) {
	t.Helper()
	peers := make(chan *capacityPeer, 8)
	s := httptest.NewUnstartedServer(nil)
	s.EnableHTTP2 = true
	s.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		"h2": func(_ *http.Server, c *tls.Conn, _ http.Handler) {
			p := &capacityPeer{framer: http2.NewFramer(c, c), requests: make(chan uint32, 32), resets: make(chan uint32, 32), pings: make(chan [8]byte, 32)}
			peers <- p
			p.serve(c)
		},
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	next := &secureDialer{address: s.Listener.Addr().String()}
	cfg, err := ParseConfig("stream-one", "authority.example", "/xhttp", `{"xmux":{"maxConnections":1}}`, false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDialer(next, "physical.example:443", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, next, peers
}

func capacityReceive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for HTTP/2 capacity event")
		var zero T
		return zero
	}
}

type capacityDialResult struct {
	conn netproxy.Conn
	err  error
}

func capacityDial(t *testing.T, d *Dialer, ctx context.Context) <-chan capacityDialResult {
	t.Helper()
	done := make(chan capacityDialResult, 1)
	finished := make(chan struct{})
	var result capacityDialResult
	go func() {
		c, err := d.DialContext(ctx, "tcp", "ignored")
		result = capacityDialResult{c, err}
		done <- result
		close(finished)
	}()
	t.Cleanup(func() {
		// Closing the pool also cancels any setup still waiting for a slot.
		d.Close()
		select {
		case <-finished:
			if result.conn != nil {
				result.conn.Close()
			}
		case <-time.After(3 * time.Second):
			t.Error("dial did not stop after pool close")
		}
	})
	return done
}

func capacityConnected(t *testing.T, done <-chan capacityDialResult) netproxy.Conn {
	t.Helper()
	r := capacityReceive(t, done)
	if r.err != nil {
		t.Fatalf("dial at peer stream limit: %v", r.err)
	}
	t.Cleanup(func() { r.conn.Close() })
	return r.conn
}

// The first context value lookup is request setup (httptrace), after acquire
// has returned. Hold two public dials here to expose observation vs reservation.
type capacityGateContext struct {
	context.Context
	once    sync.Once
	entered chan struct{}
	resume  chan struct{}
}

func (c *capacityGateContext) Value(key any) any {
	c.once.Do(func() {
		close(c.entered)
		<-c.resume
	})
	return c.Context.Value(key)
}

// Done is first consulted when acquire waits, or when admitted request setup
// installs cancellation. Either way the dial has observed the saturated peer.
type capacityWaitContext struct {
	context.Context
	once    sync.Once
	entered chan struct{}
}

func (c *capacityWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.entered) })
	return c.Context.Done()
}

func capacityBlocked(t *testing.T, done <-chan capacityDialResult) {
	t.Helper()
	select {
	case r := <-done:
		if r.conn != nil {
			r.conn.Close()
		}
		t.Fatalf("saturated dial returned before capacity was released: %v", r.err)
	case <-time.After(30 * time.Millisecond):
	}
}

func TestPoolConcurrentLastPeerSlot(t *testing.T) {
	d, next, peers := capacityFixture(t)
	sibling := dialWithCanceledContext(t, d, "tcp")
	p := capacityReceive(t, peers)
	capacityReceive(t, p.requests)
	var gates []*capacityGateContext
	var dials []<-chan capacityDialResult
	for range 2 {
		gate := &capacityGateContext{Context: context.Background(), entered: make(chan struct{}), resume: make(chan struct{})}
		gates = append(gates, gate)
		dials = append(dials, capacityDial(t, d, gate))
		t.Cleanup(func() {
			select {
			case <-gate.resume:
			default:
				close(gate.resume)
			}
		})
		capacityReceive(t, gate.entered)
	}
	close(gates[0].resume)
	a := capacityConnected(t, dials[0])
	aID := capacityReceive(t, p.requests)
	close(gates[1].resume)
	capacityBlocked(t, dials[1])
	a.Close()
	if id := capacityReceive(t, p.resets); id != aID {
		t.Fatalf("reset stream %d, want %d", id, aID)
	}
	ping := capacityReceive(t, p.pings)
	if err := p.write(func(f *http2.Framer) error { return f.WritePing(true, ping) }); err != nil {
		t.Fatal(err)
	}
	b := capacityConnected(t, dials[1])
	capacityReceive(t, p.requests)
	for _, c := range []netproxy.Conn{sibling, b} {
		if err := exchange(c, []byte("still alive")); err != nil {
			t.Fatal(err)
		}
	}
	if next.count() != 1 {
		t.Fatal("peer saturation exceeded physical connection bound")
	}
}

func TestPoolResetAckReleasesPeerCapacity(t *testing.T) {
	d, next, peers := capacityFixture(t)
	a, sibling := dialWithCanceledContext(t, d, "tcp"), dialWithCanceledContext(t, d, "tcp")
	p := capacityReceive(t, peers)
	aID := capacityReceive(t, p.requests)
	capacityReceive(t, p.requests)
	a.Close()
	if id := capacityReceive(t, p.resets); id != aID {
		t.Fatalf("reset stream %d, want %d", id, aID)
	}
	ping := capacityReceive(t, p.pings)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := &capacityWaitContext{Context: ctx, entered: make(chan struct{})}
	done := capacityDial(t, d, wait)
	capacityReceive(t, wait.entered)
	capacityBlocked(t, done)
	if err := p.write(func(f *http2.Framer) error { return f.WritePing(true, ping) }); err != nil {
		t.Fatal(err)
	}
	c := capacityConnected(t, done)
	capacityReceive(t, p.requests)
	for _, conn := range []netproxy.Conn{sibling, c} {
		if err := exchange(conn, []byte("reset acknowledged")); err != nil {
			t.Fatal(err)
		}
	}
	if next.count() != 1 {
		t.Fatal("reset opened another physical connection")
	}
}

func TestPoolSaturatedWaiterCancellation(t *testing.T) {
	d, next, peers := capacityFixture(t)
	a, sibling := dialWithCanceledContext(t, d, "tcp"), dialWithCanceledContext(t, d, "tcp")
	p := capacityReceive(t, peers)
	capacityReceive(t, p.requests)
	capacityReceive(t, p.requests)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := &capacityWaitContext{Context: ctx, entered: make(chan struct{})}
	done := capacityDial(t, d, wait)
	capacityReceive(t, wait.entered)
	capacityBlocked(t, done)
	cancel()
	if r := capacityReceive(t, done); !errors.Is(r.err, context.Canceled) || r.conn != nil {
		t.Fatalf("cancel saturated dial: conn=%v err=%v", r.conn, r.err)
	}
	a.Close()
	capacityReceive(t, p.resets)
	ping := capacityReceive(t, p.pings)
	if err := p.write(func(f *http2.Framer) error { return f.WritePing(true, ping) }); err != nil {
		t.Fatal(err)
	}
	c := dialWithCanceledContext(t, d, "tcp")
	if id := capacityReceive(t, p.requests); id != 5 {
		t.Fatalf("canceled waiter transmitted a request: next stream ID %d, want 5", id)
	}
	for _, conn := range []netproxy.Conn{sibling, c} {
		if err := exchange(conn, []byte("after cancellation")); err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	d.Close()
	if next.count() != 1 || next.closed.Load() != 1 {
		t.Fatalf("canceled waiter leaked a lease or exceeded bound: opened=%d closed=%d", next.count(), next.closed.Load())
	}
}
