package xhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

type secureDialer struct {
	address   string
	alpn      []string
	mu        sync.Mutex
	networks  []string
	addresses []string
	sockets   []net.Conn
	closed    atomic.Int32
}

type countedSocket struct {
	net.Conn
	once   sync.Once
	closed *atomic.Int32
}

func (c *countedSocket) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.closed.Add(1) })
	return err
}

func (d *secureDialer) DialContext(ctx context.Context, network, address string) (netproxy.Conn, error) {
	d.mu.Lock()
	d.networks = append(d.networks, network)
	d.addresses = append(d.addresses, address)
	d.mu.Unlock()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, err
	}
	c = &countedSocket{Conn: c, closed: &d.closed}
	d.mu.Lock()
	d.sockets = append(d.sockets, c)
	d.mu.Unlock()
	alpn := d.alpn
	if alpn == nil {
		alpn = []string{"h2"}
	}
	t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: alpn})
	if err := t.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return t, nil
}

func (d *secureDialer) count() int { d.mu.Lock(); defer d.mu.Unlock(); return len(d.sockets) }

func fixture(t *testing.T, extra string, handler http.HandlerFunc) (*Dialer, *secureDialer) {
	t.Helper()
	return fixturePath(t, "/xhttp?token=a%2Bb", extra, handler)
}

func fixturePath(t *testing.T, path, extra string, handler http.HandlerFunc) (*Dialer, *secureDialer) {
	return fixtureMode(t, "stream-one", path, extra, handler)
}

func fixtureMode(t *testing.T, mode, path, extra string, handler http.HandlerFunc) (*Dialer, *secureDialer) {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	next := &secureDialer{address: s.Listener.Addr().String()}
	cfg, err := ParseConfig(mode, "authority.example", path, extra, false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDialer(next, "physical.example:443", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, next
}

func echoHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	b := make([]byte, 32*1024)
	for {
		n, err := r.Body.Read(b)
		if n > 0 {
			if _, err := w.Write(b[:n]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		if err != nil {
			return
		}
	}
}

func dialWithCanceledContext(t *testing.T, d *Dialer, network string) netproxy.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, network, "ignored:80")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func exchange(c netproxy.Conn, payload []byte) error {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	written := make(chan error, 1)
	go func() { _, err := c.Write(payload); written <- err }()
	b := make([]byte, len(payload))
	_, err := io.ReadFull(c, b)
	if err != nil {
		c.Close()
		<-written
		return err
	}
	if err := <-written; err != nil {
		return err
	}
	if !bytes.Equal(b, payload) {
		return fmt.Errorf("echo differs")
	}
	return nil
}

func TestStreamOneWireAndLargeEcho(t *testing.T) {
	seen := make(chan string, 1)
	d, next := fixture(t, `{"headers":{},"xmux":{"maxConnections":3,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000"}}`, func(w http.ResponseWriter, r *http.Request) {
		ref, err := url.Parse(r.Referer())
		if err != nil {
			seen <- "bad referer"
			w.WriteHeader(400)
			return
		}
		pad := ref.Query().Get("x_padding")
		if r.Method != "POST" || r.ProtoMajor != 2 || r.Host != "authority.example" || r.URL.RequestURI() != "/xhttp/?token=a%2Bb" || r.Header.Get("Content-Type") != "application/grpc" || len(pad) < 100 || len(pad) > 1000 || strings.Trim(pad, "X") != "" || ref.Query().Get("token") != "" {
			seen <- fmt.Sprintf("invalid request %s %s %s", r.Method, r.Host, r.URL)
			w.WriteHeader(400)
			return
		}
		seen <- ""
		echoHandler(w, r)
	})
	c := dialWithCanceledContext(t, d, "tcp")
	if err := <-seen; err != "" {
		t.Fatal(err)
	}
	if err := exchange(c, bytes.Repeat([]byte("raw-vless-not-grpc"), 128*1024)); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.(netproxy.IntrinsicConnProvider); ok {
		t.Fatal("stream exposes intrinsic socket")
	}
	if _, ok := c.(netproxy.UnderlyingConnProvider); ok {
		t.Fatal("stream exposes raw socket")
	}
	next.mu.Lock()
	defer next.mu.Unlock()
	if next.addresses[0] != "physical.example:443" || next.networks[0] != "tcp" {
		t.Fatalf("underlay: %v %v", next.addresses, next.networks)
	}
}

func TestHalfCloseAndDeadlineReset(t *testing.T) {
	d, _ := fixture(t, "", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		b, _ := io.ReadAll(r.Body)
		w.Write(append([]byte("after-eof:"), b...))
	})
	c := dialWithCanceledContext(t, d, "tcp")
	c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read deadline: %v", err)
	}
	c.SetReadDeadline(time.Time{})
	c.SetWriteDeadline(time.Now().Add(-time.Second))
	if n, err := c.Write([]byte("not-sent")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write deadline: %d %v", n, err)
	}
	c.SetWriteDeadline(time.Time{})
	if _, err := c.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	if err := c.(netproxy.WriteCloser).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "after-eof:payload" {
		t.Fatalf("half-close: %q %v", b, err)
	}
}

func TestReadDeadlineRetainsPendingData(t *testing.T) {
	send := make(chan struct{})
	d, _ := fixture(t, "", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-send
		w.Write([]byte("retained"))
		w.(http.Flusher).Flush()
	})
	c := dialWithCanceledContext(t, d, "tcp")
	c.SetReadDeadline(time.Now().Add(-time.Second))
	close(send)
	if _, err := c.Read(make([]byte, 8)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "retained" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestWriteDeadlinePartialAndReset(t *testing.T) {
	read := make(chan struct{})
	d, _ := fixture(t, "", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-read:
		case <-r.Context().Done():
			return
		}
		echoHandler(w, r)
	})
	c := dialWithCanceledContext(t, d, "tcp")
	payload := bytes.Repeat([]byte("0123456789"), 1024*1024)
	c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	n, err := c.Write(payload)
	if !errors.Is(err, os.ErrDeadlineExceeded) || n == len(payload) {
		t.Fatalf("stalled write %d %v", n, err)
	}
	c.SetWriteDeadline(time.Time{})
	close(read)
	written := make(chan error, 1)
	go func() {
		_, err := c.Write(payload[n:])
		if err == nil {
			err = c.(netproxy.WriteCloser).CloseWrite()
		}
		written <- err
	}()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, payload) {
		t.Fatalf("partial write lost/duplicated data: got %d want %d", len(b), len(payload))
	}
}

func TestPoolConcurrencyAndCloseDrain(t *testing.T) {
	d, next := fixture(t, `{"xmux":{"maxConnections":3}}`, echoHandler)
	var conns []netproxy.Conn
	for range 12 {
		conns = append(conns, dialWithCanceledContext(t, d, "tcp"))
	}
	if next.count() != 3 {
		t.Fatalf("connections=%d", next.count())
	}
	d.Close()
	if _, err := d.DialContext(context.Background(), "tcp", "ignored"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed dial: %v", err)
	}
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func(i int, c netproxy.Conn) {
			defer wg.Done()
			defer c.Close()
			if err := exchange(c, bytes.Repeat([]byte{byte(i)}, 256*1024)); err != nil {
				t.Error(err)
			}
		}(i, c)
	}
	wg.Wait()
	d.Close()
	if next.closed.Load() != 3 {
		t.Fatalf("drained pool leaked sockets: closed %d", next.closed.Load())
	}
}

func TestIdlePoolCloseAndAgeReclaimSockets(t *testing.T) {
	for _, age := range []bool{false, true} {
		t.Run(fmt.Sprint(age), func(t *testing.T) {
			extra := `{"xmux":{"maxConnections":1}}`
			if age {
				extra = `{"xmux":{"maxConnections":1,"hMaxReusableSecs":1}}`
			}
			d, next := fixture(t, extra, echoHandler)
			c := dialWithCanceledContext(t, d, "tcp")
			c.Close()
			if age {
				time.Sleep(1100 * time.Millisecond)
			} else {
				d.Close()
			}
			if next.closed.Load() != 1 {
				t.Fatalf("idle socket not reclaimed: %d", next.closed.Load())
			}
		})
	}
}

func TestResponseFailureAndSiblingIsolation(t *testing.T) {
	d, _ := fixture(t, `{"xmux":{"maxConnections":1}}`, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		var tag [1]byte
		if _, err := io.ReadFull(r.Body, tag[:]); err != nil {
			return
		}
		if tag[0] == '!' {
			panic(http.ErrAbortHandler)
		}
		w.Write(tag[:])
		w.(http.Flusher).Flush()
		echoHandler(w, r)
	})
	a, b := dialWithCanceledContext(t, d, "tcp"), dialWithCanceledContext(t, d, "tcp")
	a.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := a.Write([]byte("!")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("RST_STREAM lost: %v", err)
	}
	if _, err := a.Write([]byte("after-reset")); err == nil {
		t.Fatal("write after reset succeeded")
	}
	a.Close()
	if err := exchange(b, []byte("sibling")); err != nil {
		t.Fatal(err)
	}
}

func TestPoolRequestRotationWaitsForActiveSibling(t *testing.T) {
	d, next := fixture(t, `{"xmux":{"maxConnections":1,"hMaxRequestTimes":2}}`, echoHandler)
	a, b := dialWithCanceledContext(t, d, "tcp"), dialWithCanceledContext(t, d, "tcp")
	a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := d.DialContext(ctx, "tcp", "ignored"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bound admission: %v", err)
	}
	if next.count() != 1 {
		t.Fatal("rotation exceeded physical bound")
	}
	if err := exchange(b, []byte("sibling remains alive")); err != nil {
		t.Fatal(err)
	}
	b.Close()
	c := dialWithCanceledContext(t, d, "tcp")
	if next.count() != 2 {
		t.Fatalf("connection not rotated: %d", next.count())
	}
	if err := exchange(c, []byte("replacement")); err != nil {
		t.Fatal(err)
	}
}

func TestPoolAgeRetirement(t *testing.T) {
	d, next := fixture(t, `{"xmux":{"maxConnections":1,"hMaxReusableSecs":1}}`, echoHandler)
	a := dialWithCanceledContext(t, d, "tcp")
	time.Sleep(1100 * time.Millisecond)
	if err := exchange(a, []byte("old active")); err != nil {
		t.Fatal(err)
	}
	a.Close()
	b := dialWithCanceledContext(t, d, "tcp")
	if next.count() != 2 {
		t.Fatal("expired connection reused")
	}
	if err := exchange(b, []byte("new")); err != nil {
		t.Fatal(err)
	}
}

func TestMagicNetworkIsolation(t *testing.T) {
	d, next := fixture(t, `{"xmux":{"maxConnections":2}}`, echoHandler)
	a := dialWithCanceledContext(t, d, (netproxy.MagicNetwork{Network: "tcp", Mark: 1}).Encode())
	b := dialWithCanceledContext(t, d, (netproxy.MagicNetwork{Network: "tcp", Mark: 2}).Encode())
	if err := exchange(a, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := exchange(b, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if next.count() != 2 {
		t.Fatal("different marks shared underlay")
	}
	next.mu.Lock()
	defer next.mu.Unlock()
	if next.networks[0] == next.networks[1] {
		t.Fatal("lost magic network")
	}
}

func TestSetupCancellationStatusAndClose(t *testing.T) {
	for _, test := range []string{"cancel", "close", "status"} {
		t.Run(test, func(t *testing.T) {
			seen := make(chan struct{})
			d, _ := fixture(t, "", func(w http.ResponseWriter, r *http.Request) {
				close(seen)
				if test == "status" {
					w.WriteHeader(403)
					return
				}
				<-r.Context().Done()
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				c, err := d.DialContext(ctx, "tcp", "ignored")
				if c != nil {
					c.Close()
				}
				done <- err
			}()
			<-seen
			if test == "cancel" {
				cancel()
			}
			if test == "close" {
				d.Close()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("setup succeeded")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("setup stuck")
			}
		})
	}
}

func TestCloseUnblocksIO(t *testing.T) {
	d, _ := fixture(t, "", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	c := dialWithCanceledContext(t, d, "tcp")
	done := make(chan error, 2)
	go func() { _, err := c.Read(make([]byte, 1)); done <- err }()
	go func() { _, err := c.Write(make([]byte, 16*1024*1024)); done <- err }()
	c.Close()
	c.Close()
	for range 2 {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("I/O unexpectedly succeeded")
			}
		case <-time.After(time.Second):
			t.Fatal("I/O stuck")
		}
	}
}

func TestTLSRequiresNegotiatedH2(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("HTTP sent without H2") }))
	defer s.Close()
	next := &secureDialer{address: s.Listener.Addr().String(), alpn: []string{}}
	cfg, err := ParseConfig("stream-one", "authority.example", "/xhttp", "", false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDialer(next, "physical.example:443", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.DialContext(context.Background(), "tcp", "ignored"); err == nil || !strings.Contains(err.Error(), "ALPN") {
		t.Fatalf("missing ALPN accepted: %v", err)
	}
	if next.closed.Load() != 1 {
		t.Fatal("ALPN failure leaked underlay")
	}
}

func TestConcurrentDialContextHandoff(t *testing.T) {
	d, _ := fixture(t, `{"xmux":{"maxConnections":3}}`, echoHandler)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c, err := d.DialContext(ctx, "tcp", "ignored")
			cancel()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			if err := exchange(c, []byte("detached")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
