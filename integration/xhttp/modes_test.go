package xhttp_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	outbound "github.com/daeuniverse/outbound/dialer"
)

func TestTLSModesAndAuto(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an official Xray executable to run real interop")
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"stream-one", "stream-up", "packet-up", "auto", ""} {
		t.Run(mode, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{serverName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			keyDER, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
			if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
				t.Fatal(err)
			}
			f := &fixture{t: t, bin: bin, mode: mode, uuid: randomUUID(t), server: freeTCPAddress(t)}
			f.echo = tcpTarget(t, func(c *net.TCPConn) { _, _ = io.Copy(c, c) })
			f.halfClose = tcpTarget(t, func(c *net.TCPConn) {
				_, _ = c.Write([]byte("peer-finished"))
				_ = c.CloseWrite()
				_, _ = io.Copy(io.Discard, c)
			})
			f.fin = tcpTarget(t, func(c *net.TCPConn) { b, _ := io.ReadAll(c); _, _ = c.Write(append([]byte("after-fin:"), b...)) })
			f.udp = udpTarget(t)
			serverMode := mode
			if mode == "" || mode == "auto" {
				serverMode = "packet-up"
			}
			f.startXray("tls-server", map[string]any{
				"log": map[string]any{"loglevel": "warning"},
				"inbounds": []any{map[string]any{
					"listen": "127.0.0.1", "port": port(f.server), "protocol": "vless",
					"settings": map[string]any{"clients": []any{map[string]any{"id": f.uuid}}, "decryption": "none"},
					"streamSettings": map[string]any{"network": "xhttp", "security": "tls",
						"xhttpSettings": map[string]any{"path": xhttpPath, "mode": serverMode},
						"tlsSettings":   map[string]any{"alpn": []string{"h2"}, "certificates": []any{map[string]any{"certificateFile": certFile, "keyFile": keyFile}}},
					},
				}},
				"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}},
			}, f.server)
			link := f.link()
			q := link.Query()
			q.Set("security", "tls")
			q.Del("support-x25519mlkem768")
			q.Del("pbk")
			q.Del("sid")
			if mode == "" {
				q.Del("mode")
			}
			link.RawQuery = q.Encode()
			// This fixture tests TLS/H2 framing and mode selection. Certificate
			// authentication is intentionally disabled for its ephemeral cert.
			d, _, err := outbound.NewNetproxyDialerFromLink(directDialer{}, &outbound.ExtraOption{AllowInsecure: true}, link.String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = d.(io.Closer).Close() })
			behavior(t, f, d)
		})
	}
}

func TestRealityAuto(t *testing.T) {
	for _, mode := range []string{"auto", ""} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, "stream-one")
			f.mode = mode
			behavior(t, f, f.outbound(t))
		})
	}
}

func TestPacketUpRangesAndRotation(t *testing.T) {
	f := newFixture(t, "packet-up")
	link := f.link()
	q := link.Query()
	q.Set("extra", `{"scMaxEachPostBytes":"4096-8192","scMinPostsIntervalMs":"1-2","xmux":{"maxConnections":2,"hMaxRequestTimes":2}}`)
	link.RawQuery = q.Encode()
	d, err := client(link)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.(io.Closer).Close() })
	c := dial(t, d, "tcp", f.echo)
	payload := bytes.Repeat([]byte("packet-boundary"), 150000)
	written := make(chan error, 1)
	go func() { _, err := c.Write(payload); written <- err }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("packet boundaries lost or duplicated bytes")
	}
	// Owner shutdown must preserve this session's future HTTP upload requests.
	_ = d.(io.Closer).Close()
	for range 6 {
		if err := exchange(c, []byte("after-owner-close")); err != nil {
			t.Fatal(err)
		}
	}
}
