package xhttp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func probeBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("INTEROP_PROBE_BIN")
	if bin == "" {
		t.Skip("set INTEROP_PROBE_BIN to a native cmd/xhttp-probe build")
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestProbeFixture(t *testing.T) {
	bin := probeBinary(t)
	for _, mode := range modes() {
		t.Run(mode, func(t *testing.T) { probeFixture(t, bin, mode) })
	}
}

func probeFixture(t *testing.T, bin, mode string) {
	f := newFixture(t, mode)
	https := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("probe HTTPS payload")) }))
	https.TLS = &tls.Config{Certificates: []tls.Certificate{newCertificate(t)}}
	https.StartTLS()
	t.Cleanup(https.Close)
	certPath := filepath.Join(t.TempDir(), "payload-ca.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: https.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buf[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			response := dnsmessage.Message{
				Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true}, Questions: query.Questions,
				Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}},
			}
			data, err := response.Pack()
			if err == nil {
				_, _ = udp.WriteToUDP(data, addr)
			}
		}
	}()
	t.Cleanup(func() { _ = udp.Close(); <-done })
	for _, trust := range []bool{false, true} {
		name := "untrusted-target"
		if trust {
			name = "explicit-ca"
		}
		t.Run(name, func(t *testing.T) {
			input := map[string]string{"link": f.link().String(), "tcp_url": https.URL, "udp_server": udp.LocalAddr().String()}
			if trust {
				input["ca_file"] = certPath
			}
			in, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			r := runProbe(t, bin, in, f.uuid, f.publicKey, f.privateKey, f.server, serverName, https.URL, certPath)
			wantPassed, wantFailed := 1, 4
			if trust {
				wantPassed, wantFailed = 5, 0
			}
			if r.OK != trust || r.Passed != wantPassed || r.Failed != wantFailed || len(r.Results) != 5 {
				t.Fatalf("unexpected probe result: %+v", r)
			}
			for i, result := range r.Results {
				if i < 4 {
					if trust && (!result.OK || result.Status != 200 || result.Bytes != int64(len("probe HTTPS payload"))) {
						t.Fatalf("HTTPS payload was not verified: %+v", result)
					}
					if !trust && (result.OK || result.Error != "certificate-invalid") {
						t.Fatalf("untrusted certificate was not rejected: %+v", result)
					}
				} else if result.Check != "udp-dns" || !result.OK || result.Answers != 1 {
					t.Fatalf("DNS payload was not verified: %+v", result)
				}
			}
		})
	}
}

type probeReport struct {
	OK             bool
	Passed, Failed int
	Results        []struct {
		Check, Error string
		OK           bool
		Status       int   `json:"http_status"`
		Bytes        int64 `json:"bytes"`
		Answers      int   `json:"dns_answers"`
	}
}

func runProbe(t *testing.T, bin string, input []byte, secrets ...string) probeReport {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.CombinedOutput()
	for _, secret := range append(secrets, "vless://") {
		if secret != "" && bytes.Contains(output, []byte(secret)) {
			t.Fatal("probe leaked input or credentials")
		}
	}
	if ctx.Err() != nil {
		t.Fatal("probe exceeded process timeout")
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("could not execute probe: %v", err)
	}
	var result probeReport
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatal("probe did not emit a single JSON report")
	}
	if result.OK && err != nil || !result.OK && (exit == nil || exit.ExitCode() != 1) {
		t.Fatal("probe exit code disagrees with report")
	}
	t.Logf("probe: %s", output)
	return result
}

func TestProbeRedaction(t *testing.T) {
	bin := probeBinary(t)
	const secret = "sensitive-probe-input"
	invalidCA := filepath.Join(t.TempDir(), secret+".pem")
	if err := os.WriteFile(invalidCA, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, link, ca, want string
	}{
		{"construction", "vless://" + secret + "@127.0.0.1:1?type=" + secret, "", "dialer-construction-failed"},
		{"missing-ca", secret, invalidCA + ".missing", "ca-file-unreadable"},
		{"invalid-ca", secret, invalidCA, "ca-file-invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input, err := json.Marshal(map[string]string{"link": test.link, "tcp_url": "https://" + secret + ".invalid", "udp_server": "127.0.0.1:1", "ca_file": test.ca})
			if err != nil {
				t.Fatal(err)
			}
			r := runProbe(t, bin, input, secret, invalidCA)
			if r.OK || r.Failed != 1 || len(r.Results) != 1 || r.Results[0].Error != test.want {
				t.Fatalf("unexpected rejection: %+v", r)
			}
		})
	}
	t.Run("invalid-json", func(t *testing.T) {
		r := runProbe(t, bin, []byte(`{"`+secret+`":"`+secret+`"}`), secret)
		if r.OK || r.Failed != 1 || len(r.Results) != 1 || r.Results[0].Error != "invalid-json" {
			t.Fatalf("unexpected JSON rejection: %+v", r)
		}
	})
}
