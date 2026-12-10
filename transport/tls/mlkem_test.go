package tls

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	utls "github.com/refraction-networking/utls"
)

type helloCapture struct {
	realityStubConn
	bytes.Buffer
}

func (c *helloCapture) Write(p []byte) (int, error) { return c.Buffer.Write(p) }
func (c *helloCapture) Read(p []byte) (int, error)  { return 0, errRealityStubConnect }

type helloDialer struct{ captures []*helloCapture }

func (d *helloDialer) DialContext(context.Context, string, string) (netproxy.Conn, error) {
	c := &helloCapture{}
	d.captures = append(d.captures, c)
	return c, nil
}

func TestExplicitMLKEMWirePolicy(t *testing.T) {
	for _, policy := range []string{"", "true", "false"} {
		t.Run(policy, func(t *testing.T) {
			u, err := url.Parse(realityTestLink(t, "/escaped%2Fpath?literal=a%2Bb"))
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			q.Set("alpn", "h2")
			if policy != "" {
				q.Set(MLKEMParameter, policy)
			}
			u.RawQuery = q.Encode()
			next := &helloDialer{}
			d, err := NewReality(u.String(), next)
			if err != nil {
				t.Fatal(err)
			}
			// Explicit policies must ignore any prior adaptive choice.
			if policy != "" {
				d.pqHybrid.Store(policy == "false")
			}
			_, err = d.DialContext(context.Background(), "tcp", "example.com:443")
			if !errors.Is(err, errRealityStubConnect) {
				t.Fatalf("handshake: %v", err)
			}
			if len(next.captures) != 1 {
				t.Fatalf("dial count=%d", len(next.captures))
			}
			records := next.captures[0].Bytes()
			var hello []byte
			for len(records) >= 5 {
				n := int(binary.BigEndian.Uint16(records[3:5]))
				if len(records) < 5+n {
					t.Fatal("truncated TLS record")
				}
				if records[0] == 22 {
					hello = append(hello, records[5:5+n]...)
				}
				records = records[5+n:]
			}
			groups := keyShareGroups(t, hello)
			want := policy == "true"
			if hasUint16(groups, uint16(utls.X25519MLKEM768)) != want || hasUint16(supportedGroups(t, hello), uint16(utls.X25519MLKEM768)) != want {
				t.Fatalf("policy %q shares=%v groups=%v", policy, groups, supportedGroups(t, hello))
			}
			if !bytes.Equal(helloExtension(t, hello, 16), []byte{0, 3, 2, 'h', '2'}) {
				t.Fatal("H2 ALPN missing from transmitted hello")
			}
			if d.spiderX != "/escaped%2Fpath?literal=a%2Bb" {
				t.Fatalf("spider path decoded twice: %s", d.spiderX)
			}
		})
	}
}

func TestExplicitMLKEMIncompatibleFingerprint(t *testing.T) {
	u, _ := url.Parse(realityTestLink(t, "/"))
	q := u.Query()
	q.Set("fp", "safari")
	q.Set(MLKEMParameter, "true")
	u.RawQuery = q.Encode()
	next := &helloDialer{}
	d, err := NewReality(u.String(), next)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.DialContext(context.Background(), "tcp", "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "Safari") || !strings.Contains(err.Error(), MLKEMParameter) {
		t.Fatalf("incompatible fingerprint: %v", err)
	}
	if len(next.captures) != 1 || next.captures[0].Len() != 0 {
		t.Fatal("incompatible hello transmitted")
	}
}

func TestMLKEMStrictValues(t *testing.T) {
	for _, values := range [][]string{{""}, {"1"}, {"TRUE"}, {"yes"}, {"true", "false"}} {
		if _, err := ParseMLKEMPolicy(url.Values{MLKEMParameter: values}); err == nil {
			t.Fatalf("accepted %v", values)
		}
	}
}
