package xhttp_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

func TestOfficialXray(t *testing.T) {
	for _, mode := range modes() {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, mode)
			d := f.official()
			behavior(t, f, d)
		})
	}
}

func TestOutbound(t *testing.T) {
	for _, mode := range modes() {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, mode)
			d := f.outbound(t)
			behavior(t, f, d)
		})
	}
}

func behavior(t *testing.T, f *fixture, d netproxy.Dialer) {
	t.Run("bidirectional-payload", func(t *testing.T) {
		c := dial(t, d, "tcp", f.echo)
		for _, size := range []int{1, 4096, 256 * 1024} {
			payload := bytes.Repeat([]byte{0, 1, 2, 3, 255, 17, 99, 128}, (size+7)/8)[:size]
			if err := exchange(c, payload); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("dial-context-cancel-after-return", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp", f.echo)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(operationTimeout)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		if err := exchange(c, []byte("payload after dial context cancellation")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("peer-half-close-eof", func(t *testing.T) {
		c := dial(t, d, "tcp", f.halfClose)
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("wait for peer EOF: %v", err)
		}
		if string(got) != "peer-finished" {
			t.Fatalf("payload before EOF: %q", got)
		}
	})
	t.Run("client-half-close", func(t *testing.T) {
		if os.Getenv("INTEROP_CLIENT_HALF_CLOSE") != "1" {
			t.Skip("Xray freedom does not propagate upload EOF as destination FIN; set INTEROP_CLIENT_HALF_CLOSE=1 to diagnose")
		}
		c := dial(t, d, "tcp", f.fin)
		if _, err := c.Write([]byte("body")); err != nil {
			t.Fatal(err)
		}
		half, ok := c.(interface{ CloseWrite() error })
		if !ok {
			t.Fatal("client does not expose CloseWrite")
		}
		if err := half.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "after-fin:body" {
			t.Fatalf("response after FIN: %q", got)
		}
	})
	t.Run("concurrent-connections", func(t *testing.T) {
		const count = 8
		var wg sync.WaitGroup
		errs := make(chan error, count)
		for i := 0; i < count; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
				c, err := d.DialContext(ctx, "tcp", f.echo)
				cancel()
				if err != nil {
					errs <- err
					return
				}
				defer c.Close()
				if err := c.SetDeadline(time.Now().Add(operationTimeout)); err != nil {
					errs <- err
					return
				}
				errs <- exchange(c, bytes.Repeat([]byte(fmt.Sprintf("connection-%d\x00", i)), 4096))
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Error(err)
			}
		}
	})
	t.Run("udp-echo", func(t *testing.T) {
		c := dial(t, d, "udp", f.udp)
		sizes := []int{1, 512, 1200}
		if os.Getenv("INTEROP_LARGE_UDP") == "1" {
			sizes = append(sizes, 8192)
		}
		for _, size := range sizes {
			t.Logf("UDP datagram size %d", size)
			payload := bytes.Repeat([]byte{byte(size), 0xff, 0x41}, (size+2)/3)[:size]
			if _, err := c.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 65535)
			n, err := c.Read(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[:n], payload) {
				t.Fatalf("UDP datagram mismatch: got %d want %d", n, len(payload))
			}
		}
	})
	t.Run("read-deadline-reset", func(t *testing.T) {
		c := dial(t, d, "tcp", f.echo)
		if err := exchange(c, []byte("establish before idle")); err != nil {
			t.Fatal(err)
		}
		if err := c.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		_, err := c.Read(make([]byte, 1))
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout, got %v", err)
		}
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		// Bound a broken reset without replacing the cleared read deadline.
		watchdog := time.AfterFunc(operationTimeout, func() { _ = c.Close() })
		defer watchdog.Stop()
		if err := exchange(c, []byte("payload after clearing expired deadline")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("write-deadline-reset", func(t *testing.T) {
		c := dial(t, d, "tcp", f.echo)
		if err := exchange(c, []byte("establish before write timeout")); err != nil {
			t.Fatal(err)
		}
		if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		n, err := c.Write([]byte("must not be sent"))
		var ne net.Error
		if n != 0 || !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected zero-byte timeout, got %d, %v", n, err)
		}
		if err := c.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		watchdog := time.AfterFunc(operationTimeout, func() { _ = c.Close() })
		defer watchdog.Stop()
		if err := exchange(c, []byte("payload after clearing expired write deadline")); err != nil {
			t.Fatal(err)
		}
	})
}

func TestOutboundRejects(t *testing.T) {
	for _, mode := range modes() {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, mode)
			// A passing positive control prevents unsupported transports from making
			// every negative test appear to pass.
			d := f.outbound(t)
			c := dial(t, d, "tcp", f.echo)
			if err := exchange(c, []byte("positive control")); err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct{ name, key, value string }{
				{"wrong-key", "pbk", base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())},
				{"wrong-uuid", "uuid", randomUUID(t)},
				{"incompatible-fingerprint", "fp", "safari"},
				{"explicit-false", "support-x25519mlkem768", "false"},
			} {
				t.Run(test.name, func(t *testing.T) {
					link := f.link()
					if test.key == "uuid" {
						link.User = url.User(test.value)
					} else {
						q := link.Query()
						q.Set(test.key, test.value)
						link.RawQuery = q.Encode()
					}
					d, err := client(link)
					if err != nil {
						t.Logf("rejected during construction: %v", err)
						return
					}
					if closer, ok := d.(io.Closer); ok {
						defer closer.Close()
					}
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					c, err := d.DialContext(ctx, "tcp", f.echo)
					if err != nil {
						t.Logf("rejected during dial: %v", err)
						return
					}
					defer c.Close()
					if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
						t.Fatal(err)
					}
					if err := exchange(c, []byte("must not echo")); err == nil {
						t.Fatal("invalid client exchanged payload")
					} else {
						t.Logf("payload rejected: %v", err)
					}
				})
			}
		})
	}
}
