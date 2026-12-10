package xhttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/net/http2"
)

type splitCapacityPeer struct {
	gets, posts atomic.Int32
}

func splitCapacityFixture(t *testing.T, mode, extra string, capacity uint32, getBarrier int32) (*Dialer, *secureDialer, *splitCapacityPeer) {
	t.Helper()
	p := new(splitCapacityPeer)
	var mu sync.Mutex
	sessions := make(map[string]chan []byte)
	roles := make(map[string]string)
	gate := make(chan struct{})
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.Split(strings.TrimPrefix(r.URL.Path, "/xhttp/"), "/")[0]
		mu.Lock()
		data := sessions[id]
		if data == nil {
			data = make(chan []byte, 8)
			sessions[id] = data
		}
		if role := roles[r.RemoteAddr]; role != "" && role != r.Method {
			t.Errorf("socket %s serves both GET and POST", r.RemoteAddr)
		}
		roles[r.RemoteAddr] = r.Method
		mu.Unlock()
		if r.Method == http.MethodGet {
			if p.gets.Add(1) == getBarrier {
				close(gate)
			}
			if getBarrier > 0 {
				select {
				case <-gate:
				case <-r.Context().Done():
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			for {
				select {
				case b := <-data:
					if _, err := w.Write(b); err != nil {
						return
					}
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				}
			}
		}
		p.posts.Add(1)
		if mode == "stream-up" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}
		b := make([]byte, 1024)
		for {
			n, err := r.Body.Read(b)
			if n > 0 {
				select {
				case data <- append([]byte(nil), b[:n]...):
				case <-r.Context().Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}))
	s.EnableHTTP2 = true
	if err := http2.ConfigureServer(s.Config, &http2.Server{MaxConcurrentStreams: capacity}); err != nil {
		t.Fatal(err)
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	next := &secureDialer{address: s.Listener.Addr().String()}
	cfg, err := ParseConfig(mode, "authority.example", "/xhttp", extra, false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDialer(next, "physical.example:443", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, next, p
}

func capacityExchange(t *testing.T, c netproxy.Conn) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Write([]byte("hello")); n != 5 || err != nil {
		t.Fatalf("write accepted=%d err=%v", n, err)
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatalf("payload cannot progress: %q %v", b, err)
	}
}

func TestSplitModeUploadCapacity(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		capacity   uint32
		sessions   int
		barrier    int32
	}{
		{"packet_one_slot", "packet-up", 1, 1, 0},
		{"stream_one_slot", "stream-up", 1, 1, 0},
		{"packet_two_GETs", "packet-up", 2, 2, 0},
		{"stream_concurrent_GETs", "stream-up", 2, 2, 2},
		{"auto_one_slot", "auto", 1, 1, 0},
		{"omitted_one_slot", "", 1, 1, 0},
	} {
		for _, extra := range []string{"", `{"xmux":{"maxConnections":2}}`} {
			t.Run(tc.name+"/"+extra, func(t *testing.T) {
				d, next, p := splitCapacityFixture(t, tc.mode, extra, tc.capacity, tc.barrier)
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				conns := make([]netproxy.Conn, tc.sessions)
				errs := make([]error, tc.sessions)
				var wg sync.WaitGroup
				for i := range conns {
					wg.Add(1)
					go func() {
						defer wg.Done()
						conns[i], errs[i] = d.DialContext(ctx, "tcp", "ignored")
					}()
				}
				wg.Wait()
				for _, c := range conns {
					if c != nil {
						defer c.Close()
					}
				}
				for _, err := range errs {
					if err != nil {
						t.Fatalf("dial failed: %v (GET=%d POST=%d)", err, p.gets.Load(), p.posts.Load())
					}
				}
				for _, c := range conns {
					capacityExchange(t, c)
				}
				if p.gets.Load() != int32(tc.sessions) || p.posts.Load() != int32(tc.sessions) || next.count() != 2 {
					t.Fatalf("GET=%d POST=%d physical=%d", p.gets.Load(), p.posts.Load(), next.count())
				}
			})
		}
	}
}

func TestSplitModeQueuedSession(t *testing.T) {
	for _, mode := range []string{"stream-up", "packet-up"} {
		for _, extra := range []string{"", `{"xmux":{"maxConnections":2}}`} {
			t.Run(mode+"/"+extra, func(t *testing.T) {
				d, next, p := splitCapacityFixture(t, mode, extra, 1, 0)
				first := dialWithCanceledContext(t, d, "tcp")
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				type result struct {
					conn netproxy.Conn
					err  error
				}
				pending := make(chan result, 1)
				go func() {
					c, err := d.DialContext(ctx, "tcp", "ignored")
					pending <- result{c, err}
				}()
				received := false
				defer func() {
					cancel()
					if !received {
						if r := <-pending; r.conn != nil {
							r.conn.Close()
						}
					}
				}()
				select {
				case r := <-pending:
					received = true
					if r.conn != nil {
						r.conn.Close()
					}
					t.Fatalf("second dial did not queue: %v", r.err)
				case <-time.After(50 * time.Millisecond):
				}
				capacityExchange(t, first)
				if p.gets.Load() != 1 || next.count() != 2 {
					t.Fatalf("queued GET exceeded capacity: GET=%d physical=%d", p.gets.Load(), next.count())
				}
				first.Close()
				r := <-pending
				received = true
				if r.err != nil {
					t.Fatalf("queued dial failed after first closed: %v", r.err)
				}
				defer r.conn.Close()
				capacityExchange(t, r.conn)
				if p.gets.Load() != 2 || p.posts.Load() != 2 || next.count() != 2 {
					t.Fatalf("GET=%d POST=%d physical=%d", p.gets.Load(), p.posts.Load(), next.count())
				}
			})
		}
	}
}

func TestStreamOneDefaultConnectionReuse(t *testing.T) {
	for _, extra := range []string{"", `{"xmux":{"maxConnections":1}}`} {
		t.Run(extra, func(t *testing.T) {
			d, next := fixture(t, extra, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("stream-one sent %s", r.Method)
				}
				echoHandler(w, r)
			})
			first := dialWithCanceledContext(t, d, "tcp")
			second := dialWithCanceledContext(t, d, "tcp")
			capacityExchange(t, first)
			capacityExchange(t, second)
			if next.count() != 1 {
				t.Fatalf("physical=%d, want one shared connection", next.count())
			}
		})
	}
}
