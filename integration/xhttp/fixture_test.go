package xhttp_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	outbound "github.com/daeuniverse/outbound/dialer"
	_ "github.com/daeuniverse/outbound/dialer/v2ray"
	"github.com/daeuniverse/outbound/netproxy"
	_ "github.com/daeuniverse/outbound/protocol/vless"
	"golang.org/x/net/proxy"
)

const operationTimeout = 8 * time.Second
const serverName = "cover.interop.test"
const xhttpPath = "/xhttp"

var xmuxSettings = map[string]any{"hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000", "maxConnections": 3}

type fixture struct {
	t                                                       *testing.T
	bin, mode, server, uuid, privateKey, publicKey, shortID string
	echo, udp, halfClose, fin                               string
}

type lockedLog struct {
	sync.Mutex
	bytes.Buffer
}

func (l *lockedLog) Write(b []byte) (int, error) {
	l.Lock()
	defer l.Unlock()
	return l.Buffer.Write(b)
}

func (l *lockedLog) text() string {
	l.Lock()
	defer l.Unlock()
	return l.Buffer.String()
}

func randomUUID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func newFixture(t *testing.T, mode string) *fixture {
	t.Helper()
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an official Xray executable to run real interop")
	}
	var err error
	bin, err = filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()
	version, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("Xray version: %v\n%s", err, version)
	}
	t.Logf("binary: %s", strings.TrimSpace(string(version)))
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, bin: bin, mode: mode, uuid: randomUUID(t), privateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()), publicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}
	cover := newCover(t)
	f.echo = tcpTarget(t, func(c *net.TCPConn) { _, _ = io.Copy(c, c) })
	f.halfClose = tcpTarget(t, func(c *net.TCPConn) {
		_, _ = c.Write([]byte("peer-finished"))
		_ = c.CloseWrite()
		_, _ = io.Copy(io.Discard, c)
	})
	f.fin = tcpTarget(t, func(c *net.TCPConn) {
		data, err := io.ReadAll(io.LimitReader(c, 1<<20))
		if err == nil {
			_, _ = c.Write(append([]byte("after-fin:"), data...))
		}
	})
	f.udp = udpTarget(t)
	f.server = freeTCPAddress(t)
	f.startXray("server", map[string]any{
		"log": map[string]any{"loglevel": "debug"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port(f.server), "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": f.uuid}}, "decryption": "none"},
			"streamSettings": map[string]any{
				"network": "xhttp", "security": "reality",
				"xhttpSettings":   map[string]any{"path": xhttpPath, "mode": mode},
				"realitySettings": map[string]any{"show": true, "target": cover, "serverNames": []string{serverName}, "privateKey": f.privateKey, "shortIds": []string{f.shortID}},
			},
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}},
	}, f.server)
	return f
}

func newCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: serverName}, DNSNames: []string{serverName}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newCover(t *testing.T) string {
	t.Helper()
	cert := newCertificate(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ephemeral REALITY cover\n")
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	// Verify the actual listener before using it as REALITY's target.
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: operationTimeout}, "tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if err != nil {
		t.Fatal(err)
	}
	state := c.ConnectionState()
	_ = c.Close()
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h2" {
		t.Fatalf("cover negotiated version=%x ALPN=%q", state.Version, state.NegotiatedProtocol)
	}
	t.Log("cover requires TLS 1.3, ALPN h2, X25519MLKEM768; ephemeral ECDSA certificate")
	return srv.Listener.Addr().String()
}

func tcpTarget(t *testing.T, serve func(*net.TCPConn)) string {
	t.Helper()
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	active := make(map[*net.TCPConn]bool)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.AcceptTCP()
			if err != nil {
				return
			}
			mu.Lock()
			active[c] = true
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				defer func() { mu.Lock(); delete(active, c); mu.Unlock() }()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				serve(c)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		for c := range active {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return l.Addr().String()
}

func udpTarget(t *testing.T) string {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(buf[:n], addr)
		}
	}()
	t.Cleanup(func() { _ = c.Close(); <-done })
	return c.LocalAddr().String()
}

func port(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return n
}

func freeTCPAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func (f *fixture) startXray(name string, config any, ready string) {
	f.t.Helper()
	b, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		f.t.Fatal(err)
	}
	path := filepath.Join(f.t.TempDir(), name+".json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		f.t.Fatal(err)
	}
	cmd := exec.Command(f.bin, "run", "-config", path)
	log := new(lockedLog)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		f.t.Fatal(err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(done) }()
	f.t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				f.t.Errorf("%s process did not exit after kill", name)
			}
		}
		if f.t.Failed() || os.Getenv("INTEROP_VERBOSE_LOGS") == "1" {
			f.t.Logf("%s Xray log:\n%s", name, log.text())
		}
	})
	deadline := time.Now().Add(operationTimeout)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			f.t.Fatalf("%s exited: %v\n%s", name, waitErr, log.text())
		default:
		}
		c, err := net.DialTimeout("tcp", ready, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.t.Fatalf("%s did not listen on %s\n%s", name, ready, log.text())
}

type officialDialer struct {
	tcp proxy.ContextDialer
	udp string
}

func (d officialDialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	if network == "udp" {
		return (&net.Dialer{}).DialContext(ctx, "udp", d.udp)
	}
	return d.tcp.DialContext(ctx, network, addr)
}

func (f *fixture) official() netproxy.Dialer {
	socks := freeTCPAddress(f.t)
	udpForward := freeTCPAddress(f.t)
	f.startXray("client", map[string]any{
		"log": map[string]any{"loglevel": "debug"},
		"inbounds": []any{
			map[string]any{"listen": "127.0.0.1", "port": port(socks), "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": false}},
			map[string]any{"listen": "127.0.0.1", "port": port(udpForward), "protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1", "port": port(f.udp), "network": "udp"}},
		},
		"outbounds": []any{map[string]any{
			"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{"address": "127.0.0.1", "port": port(f.server), "users": []any{map[string]any{"id": f.uuid, "encryption": "none"}}}}},
			"streamSettings": map[string]any{
				"network": "xhttp", "security": "reality",
				"xhttpSettings":   map[string]any{"path": xhttpPath, "mode": f.mode, "xmux": xmuxSettings},
				"realitySettings": map[string]any{"show": true, "fingerprint": "chrome", "serverName": serverName, "password": f.publicKey, "shortId": f.shortID},
			},
		}},
	}, socks)
	d, err := proxy.SOCKS5("tcp", socks, nil, &net.Dialer{Timeout: operationTimeout})
	if err != nil {
		f.t.Fatal(err)
	}
	return officialDialer{tcp: d.(proxy.ContextDialer), udp: udpForward}
}

type directDialer struct{}

func (directDialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	m, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, m.Network, addr)
}

func (f *fixture) link() *url.URL {
	extra, err := json.Marshal(map[string]any{"xmux": xmuxSettings})
	if err != nil {
		f.t.Fatal(err)
	}
	return &url.URL{Scheme: "vless", User: url.User(f.uuid), Host: f.server, RawQuery: url.Values{
		"type": {"xhttp"}, "security": {"reality"}, "fp": {"chrome"}, "mode": {f.mode}, "support-x25519mlkem768": {"true"},
		"pbk": {f.publicKey}, "sid": {f.shortID}, "sni": {serverName}, "path": {xhttpPath}, "encryption": {"none"},
		"extra": {string(extra)},
	}.Encode()}
}

func client(link *url.URL) (netproxy.Dialer, error) {
	d, _, err := outbound.NewNetproxyDialerFromLink(directDialer{}, &outbound.ExtraOption{}, link.String())
	return d, err
}

func (f *fixture) outbound(t *testing.T) netproxy.Dialer {
	t.Helper()
	d, err := client(f.link())
	if err != nil {
		t.Fatalf("construct outbound client: %v", err)
	}
	if closer, ok := d.(io.Closer); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	return d
}

func modes() []string {
	if value := os.Getenv("INTEROP_MODES"); value != "" {
		return strings.Split(value, ",")
	}
	return []string{"stream-one"}
}

func dial(t *testing.T, d netproxy.Dialer, network, addr string) netproxy.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(operationTimeout)); err != nil {
		t.Fatal(err)
	}
	return c
}

func exchange(c netproxy.Conn, payload []byte) error {
	if _, err := c.Write(payload); err != nil {
		return fmt.Errorf("write payload: %w", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if !bytes.Equal(payload, got) {
		return fmt.Errorf("echo mismatch")
	}
	return nil
}
