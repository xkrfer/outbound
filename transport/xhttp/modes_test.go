package xhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

func TestStreamUpPairingPaddingAndHalfClose(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	defer writer.Close()
	paths := make(chan string, 2)
	d, _ := fixtureMode(t, "stream-up", "/xhttp?token=a%2Bb", "", func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		if r.URL.RawQuery != "token=a%2Bb" || r.Host != "authority.example" {
			t.Error("lost query or authority")
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if r.Method == http.MethodGet {
			b, _ := io.ReadAll(reader)
			_, _ = w.Write(append([]byte("after-eof:"), b...))
			return
		}
		if r.Header.Get("Content-Type") != "application/grpc" {
			t.Error("missing streaming content type")
		}
		// Enough padding to fill H2 flow control unless the client drains it.
		_, _ = w.Write(bytes.Repeat([]byte("X"), 2*1024*1024))
		w.(http.Flusher).Flush()
		_, _ = io.Copy(writer, r.Body)
		_ = writer.Close()
	})
	c := dialWithCanceledContext(t, d, "tcp")
	a, b := <-paths, <-paths
	if a != b || !strings.HasPrefix(a, "/xhttp/") || a == "/xhttp/" {
		t.Fatalf("unpaired session paths %q %q", a, b)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	if err := c.(netproxy.WriteCloser).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "after-eof:payload" {
		t.Fatal(fmt.Sprintf("half-close response %q, %v", got, err))
	}
}

// A single-session peer checks the packet wire contract without implementing
// VLESS. The independent Xray fixture covers the complete protocol stack.
type packetPeer struct {
	data      chan []byte
	done      chan struct{}
	mu        sync.Mutex
	session   string
	sequence  int
	maxBytes  int
	beforeAck func()
}

func newPacketPeer() *packetPeer {
	return &packetPeer{data: make(chan []byte), done: make(chan struct{}), maxBytes: 1000000}
}

func (p *packetPeer) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/xhttp/"), "/")
	p.mu.Lock()
	if p.session == "" {
		p.session = parts[0]
	}
	if parts[0] == "" || parts[0] != p.session || r.URL.RawQuery != "token=a%2Bb" || r.Referer() == "" {
		t.Error("bad session/query/padding")
	}
	p.mu.Unlock()
	if r.Method == http.MethodGet {
		defer close(p.done)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		for {
			select {
			case b := <-p.data:
				if _, err := w.Write(b); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	p.mu.Lock()
	if len(parts) != 2 || parts[1] != strconv.Itoa(p.sequence) || len(b) == 0 || len(b) > p.maxBytes || r.ContentLength != int64(len(b)) || r.Header.Get("Content-Type") != "" {
		t.Errorf("invalid packet %q size=%d length=%d sequence=%d", r.URL.Path, len(b), r.ContentLength, p.sequence)
	}
	p.sequence++
	p.mu.Unlock()
	select {
	case p.data <- b:
	case <-p.done:
		return
	case <-r.Context().Done():
		return
	}
	if p.beforeAck != nil {
		p.beforeAck()
	}
	w.WriteHeader(200)
}

func TestPacketUpBatchingDeadlinesAndCloseWrite(t *testing.T) {
	p := newPacketPeer()
	p.maxBytes = 1024
	d, _ := fixtureMode(t, "packet-up", "/xhttp?token=a%2Bb", `{"scMaxEachPostBytes":1024,"scMinPostsIntervalMs":20}`, func(w http.ResponseWriter, r *http.Request) { p.serve(t, w, r) })
	c := dialWithCanceledContext(t, d, "tcp")
	if _, err := c.Write(nil); err != nil {
		t.Fatal(err)
	}
	if err := exchange(c, bytes.Repeat([]byte("abc"), 3000)); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Time{})
	c.SetWriteDeadline(time.Now().Add(-time.Second))
	if n, err := c.Write([]byte("unsent")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("%d %v", n, err)
	}
	c.SetWriteDeadline(time.Time{})
	if err := exchange(c, []byte("after-reset")); err != nil {
		t.Fatal(err)
	}
	if err := c.(netproxy.WriteCloser).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("packet-up invented EOF: %v", err)
	}
	c.Close()
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("GET not canceled")
	}
}

func TestPacketUpPartialWriteReset(t *testing.T) {
	p := newPacketPeer()
	p.maxBytes = 4096
	resume := make(chan struct{})
	var once sync.Once
	p.beforeAck = func() { once.Do(func() { <-resume }) }
	d, _ := fixtureMode(t, "packet-up", "/xhttp?token=a%2Bb", `{"scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1}`, func(w http.ResponseWriter, r *http.Request) { p.serve(t, w, r) })
	c := dialWithCanceledContext(t, d, "tcp")
	payload := bytes.Repeat([]byte("partial"), 10000)
	c.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	n, err := c.Write(payload)
	if !errors.Is(err, os.ErrDeadlineExceeded) || n == 0 || n == len(payload) {
		close(resume)
		t.Fatalf("%d %v", n, err)
	}
	c.SetWriteDeadline(time.Time{})
	close(resume)
	written := make(chan error, 1)
	go func() { _, err := c.Write(payload[n:]); written <- err }()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(payload))
	_, err = io.ReadFull(c, got)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("partial write lost or duplicated bytes")
	}
}

func TestPacketUpFailureDoesNotRetry(t *testing.T) {
	var posts atomic.Int32
	d, _ := fixtureMode(t, "packet-up", "/xhttp", "", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		posts.Add(1)
		w.WriteHeader(413)
	})
	c := dialWithCanceledContext(t, d, "tcp")
	c.SetDeadline(time.Now().Add(time.Second))
	_, _ = c.Write([]byte("rejected"))
	if _, err := c.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "413") {
		t.Fatalf("lost POST failure: %v", err)
	}
	if _, err := c.Write([]byte("later")); err == nil {
		t.Fatal("write after failed POST succeeded")
	}
	if posts.Load() != 1 {
		t.Fatal("POST replayed")
	}
}

func TestPacketUpRotationAndOwnerDrain(t *testing.T) {
	for _, limit := range []string{`"hMaxRequestTimes":2`, `"hMaxReusableSecs":1`} {
		t.Run(limit, func(t *testing.T) {
			p := newPacketPeer()
			d, next := fixtureMode(t, "packet-up", "/xhttp?token=a%2Bb", `{"xmux":{"maxConnections":2,`+limit+`}}`, func(w http.ResponseWriter, r *http.Request) { p.serve(t, w, r) })
			c := dialWithCanceledContext(t, d, (netproxy.MagicNetwork{Network: "tcp", Mark: 7}).Encode())
			for i := 0; i < 6; i++ {
				if i == 2 {
					if strings.Contains(limit, "Secs") {
						time.Sleep(1100 * time.Millisecond)
					}
					d.Close()
					if _, err := d.DialContext(context.Background(), "tcp", "ignored"); !errors.Is(err, net.ErrClosed) {
						t.Fatalf("closed owner admitted session: %v", err)
					}
				}
				if err := exchange(c, []byte("rotate-upload-with-live-download")); err != nil {
					t.Fatal(err)
				}
				if next.count()-int(next.closed.Load()) > 2 {
					t.Fatal("physical bound exceeded")
				}
			}
			if next.count() < 3 {
				t.Fatal("upload connection did not rotate")
			}
			c.Close()
			deadline := time.Now().Add(time.Second)
			for next.count() != int(next.closed.Load()) && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if next.count() != int(next.closed.Load()) {
				t.Fatal("sockets leaked after owner/session close")
			}
			next.mu.Lock()
			defer next.mu.Unlock()
			for _, network := range next.networks {
				if network != (netproxy.MagicNetwork{Network: "tcp", Mark: 7}).Encode() {
					t.Fatal("lost magic network")
				}
			}
		})
	}
}

func TestStreamUpUploadSetupFailureCleansGET(t *testing.T) {
	for _, status := range []bool{false, true} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			getDone := make(chan struct{})
			d, _ := fixtureMode(t, "stream-up", "/xhttp", "", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					defer close(getDone)
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				if status {
					w.WriteHeader(403)
					return
				}
				<-r.Context().Done()
			})
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			c, err := d.DialContext(ctx, "tcp", "ignored")
			if c != nil {
				c.Close()
			}
			if err == nil || (!status && !errors.Is(err, context.DeadlineExceeded)) {
				t.Fatalf("setup: %v", err)
			}
			select {
			case <-getDone:
			case <-time.After(time.Second):
				t.Fatal("failed upload left GET alive")
			}
		})
	}
}
