package v2ray_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/dialer/v2ray"
	"github.com/daeuniverse/outbound/netproxy"
	_ "github.com/daeuniverse/outbound/protocol/vless"
	tlsTransport "github.com/daeuniverse/outbound/transport/tls"
)

const xhttpBase = "vless://00000000-0000-0000-0000-000000000001@127.0.0.1:443?type=xhttp&security=reality&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid="

func TestXHTTPRoundTripAndIdentity(t *testing.T) {
	identities := make(map[string]bool)
	for _, policy := range []string{"", "true", "false"} {
		for _, mode := range []string{"", "auto", "stream-one"} {
			u, _ := url.Parse(xhttpBase)
			q := u.Query()
			q.Set("path", "/nested%2Fpath?token=a%2Bb&x=1")
			q.Set("host", "authority.example")
			q.Set("sni", "sni.example")
			q.Set("spx", "/cover%2Fpath?escaped=%26&plus=a+b")
			q.Set("extra", `{"headers":{},"xmux":{"maxConnections":3,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000"}}`)
			if policy != "" {
				q.Set(tlsTransport.MLKEMParameter, policy)
			}
			if mode != "" {
				q.Set("mode", mode)
			}
			u.RawQuery = q.Encode()
			a, err := v2ray.ParseVlessURL(u.String())
			if err != nil {
				t.Fatal(err)
			}
			link := a.ExportToURL()
			b, err := v2ray.ParseVlessURL(link)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("roundtrip changed effective node: %#v %#v", a, b)
			}
			if identities[link] {
				t.Fatal("distinct policy/mode identities collapsed")
			}
			identities[link] = true
			exported, _ := url.Parse(link)
			if _, ok := exported.Query()["sid"]; !ok {
				t.Fatal("empty short ID lost")
			}
		}
	}
}

func TestXHTTPRejectsUnsupportedConfiguration(t *testing.T) {
	for _, change := range []struct{ key, value string }{
		{"flow", "xtls-rprx-vision"}, {"mode", "stream-up"}, {"mode", "packet-up"}, {"mode", "unknown"}, {"security", "none"}, {"security", "unknown"}, {"headerType", "http"}, {"alpn", "http/1.1"}, {"alpn", "h3"}, {"encryption", "anything"},
		{tlsTransport.MLKEMParameter, ""}, {tlsTransport.MLKEMParameter, "TRUE"}, {"extra", "null"}, {"extra", "[]"}, {"extra", "{"}, {"extra", `{"downloadSettings":{}}`}, {"extra", `{"headers":{"X-Test":"ignored"}}`}, {"extra", `{"xmux":{"maxConcurrency":3}}`}, {"extra", `{"xmux":{"maxConnections":0}}`}, {"extra", `{"xmux":{"maxConnections":1.5}}`}, {"extra", `{"xmux":{"hMaxRequestTimes":"900-600"}}`}, {"extra", `{"xmux":{"hMaxReusableSecs":-1}}`},
	} {
		t.Run(change.key+change.value, func(t *testing.T) {
			u, _ := url.Parse(xhttpBase)
			q := u.Query()
			q.Set(change.key, change.value)
			u.RawQuery = q.Encode()
			if _, err := v2ray.ParseVlessURL(u.String()); err == nil {
				t.Fatalf("accepted %s=%s", change.key, change.value)
			}
		})
	}
	if _, err := v2ray.ParseVlessURL(xhttpBase + "&support-x25519mlkem768=true&support-x25519mlkem768=false"); err == nil {
		t.Fatal("duplicate policy accepted")
	}
	if _, err := v2ray.ParseVlessURL(xhttpBase + "&support-x25519mlkem768=%GG"); err == nil {
		t.Fatal("malformed policy escaped into Auto")
	}
	if _, err := v2ray.ParseVlessURL(strings.Replace(xhttpBase, "security=reality", "security=tls", 1)); err == nil {
		t.Fatal("TLS auto accepted")
	}
}

type borrowedDialer struct{ closed atomic.Bool }

func (d *borrowedDialer) DialContext(ctx context.Context, network, address string) (netproxy.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", address)
}
func (d *borrowedDialer) Close() error { d.closed.Store(true); return nil }

func TestXHTTPTLSWrappersAndOwnedClose(t *testing.T) {
	for _, fp := range []string{"", "chrome"} {
		t.Run(fp, func(t *testing.T) {
			seen := make(chan string, 1)
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.TLS.NegotiatedProtocol
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				// VLESS IPv4 request header, followed by raw payload and EOF.
				header := make([]byte, 26)
				if _, err := io.ReadFull(r.Body, header); err != nil {
					return
				}
				payload, _ := io.ReadAll(r.Body)
				w.Write(append([]byte{0, 0}, payload...))
			}))
			s.EnableHTTP2 = true
			s.StartTLS()
			defer s.Close()
			u, _ := url.Parse(xhttpBase)
			u.Host = s.Listener.Addr().String()
			q := u.Query()
			q.Set("security", "tls")
			q.Set("mode", "stream-one")
			q.Set("fp", fp)
			u.RawQuery = q.Encode()
			base := &borrowedDialer{}
			d, _, err := dialer.NewNetproxyDialerFromLink(base, &dialer.ExtraOption{AllowInsecure: true, TlsImplementation: "tls"}, u.String())
			if err != nil {
				t.Fatal(err)
			}
			closer, ok := d.(io.Closer)
			if !ok {
				t.Fatal("VLESS hides XHTTP pool ownership")
			}
			defer closer.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c, err := d.DialContext(ctx, "tcp", "127.0.0.1:1234")
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if got := <-seen; got != "h2" {
				t.Fatalf("negotiated %q", got)
			}
			empty, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:1234")
			if err != nil {
				t.Fatal(err)
			}
			defer empty.Close()
			<-seen
			empty.SetDeadline(time.Now().Add(5 * time.Second))
			if err := empty.(netproxy.WriteCloser).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(empty); err != nil || len(b) != 0 {
				t.Fatalf("immediate half-close: %q %v", b, err)
			}
			empty.Close()
			closer.Close()
			if base.closed.Load() {
				t.Fatal("closed caller's base dialer")
			}
			if _, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:1234"); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("closed pool admitted dial: %v", err)
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write([]byte("payload")); err != nil {
				t.Fatal(err)
			}
			if err := c.(netproxy.WriteCloser).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(c)
			if err != nil || string(b) != "payload" {
				t.Fatalf("drain after owner close: %q %v", b, err)
			}
		})
	}
}
