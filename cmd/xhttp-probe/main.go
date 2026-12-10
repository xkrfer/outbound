// Command xhttp-probe reads credentials only from stdin and emits fixed error classes.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	outbound "github.com/daeuniverse/outbound/dialer"
	_ "github.com/daeuniverse/outbound/dialer/v2ray"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/logger"
	_ "github.com/daeuniverse/outbound/protocol/vless"
	"golang.org/x/net/dns/dnsmessage"
)

type input struct {
	Link      string `json:"link"`
	TCPURL    string `json:"tcp_url"`
	UDPServer string `json:"udp_server"`
	CAFile    string `json:"ca_file,omitempty"`
}

type result struct {
	Check   string `json:"check"`
	OK      bool   `json:"ok"`
	Status  int    `json:"http_status,omitempty"`
	Bytes   int64  `json:"bytes,omitempty"`
	Answers int    `json:"dns_answers,omitempty"`
	Error   string `json:"error,omitempty"`
}

type report struct {
	OK      bool     `json:"ok"`
	Passed  int      `json:"passed"`
	Failed  int      `json:"failed"`
	Results []result `json:"results"`
}

type direct struct{}

func (direct) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	m, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, m.Network, addr)
}

func errorClass(err error) string {
	if err == nil {
		return ""
	}
	var certificateError *tls.CertificateVerificationError
	if errors.As(err, &certificateError) {
		return "certificate-invalid"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	return "operation-failed"
}

func run(in input) report {
	r := report{}
	add := func(v result) {
		r.Results = append(r.Results, v)
		if v.OK {
			r.Passed++
		} else {
			r.Failed++
		}
	}
	u, err := url.Parse(in.TCPURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		add(result{Check: "input", Error: "tcp_url-must-be-https"})
		return r
	}
	if _, _, err := net.SplitHostPort(in.UDPServer); err != nil {
		add(result{Check: "input", Error: "udp_server-must-be-host-port"})
		return r
	}
	var roots *x509.CertPool
	if in.CAFile != "" {
		pem, err := os.ReadFile(in.CAFile)
		if err != nil {
			add(result{Check: "input", Error: "ca-file-unreadable"})
			return r
		}
		roots, err = x509.SystemCertPool()
		if err != nil {
			add(result{Check: "input", Error: "system-roots-unavailable"})
			return r
		}
		if !roots.AppendCertsFromPEM(pem) {
			add(result{Check: "input", Error: "ca-file-invalid"})
			return r
		}
	}
	d, _, err := outbound.NewNetproxyDialerFromLink(direct{}, &outbound.ExtraOption{}, in.Link)
	if err != nil {
		add(result{Check: "construct", Error: "dialer-construction-failed"})
		return r
	}
	if c, ok := d.(io.Closer); ok {
		defer c.Close()
	}
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: true,
		TLSClientConfig:     &tls.Config{RootCAs: roots},
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			c, err := d.DialContext(ctx, network, addr)
			cancel()
			if err != nil {
				return nil, err
			}
			if err := c.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
				c.Close()
				return nil, err
			}
			return &netproxy.FakeNetConn{Conn: c, LAddr: &net.TCPAddr{}, RAddr: &net.TCPAddr{}}, nil
		},
	}
	defer transport.CloseIdleConnections()
	hc := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	https := func(name string) result {
		v := result{Check: name}
		resp, err := hc.Get(in.TCPURL)
		if err != nil {
			v.Error = errorClass(err)
			return v
		}
		defer resp.Body.Close()
		v.Status = resp.StatusCode
		v.Bytes, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			v.Error = errorClass(err)
			return v
		}
		v.OK = resp.StatusCode >= 200 && resp.StatusCode < 400
		if !v.OK {
			v.Error = "http-status"
		}
		return v
	}
	add(https("https-serial"))
	var wg sync.WaitGroup
	results := make([]result, 3)
	for i := range results {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results[i] = https("https-concurrent") }(i)
	}
	wg.Wait()
	for _, v := range results {
		add(v)
	}
	add(dns(d, in.UDPServer, u.Hostname()))
	r.OK = r.Failed == 0
	return r
}

func dns(d netproxy.Dialer, server, hostname string) result {
	r := result{Check: "udp-dns"}
	name, err := dnsmessage.NewName(hostname + ".")
	if err != nil {
		r.Error = "invalid-dns-name"
		return r
	}
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		r.Error = "random-source"
		return r
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{question}}).Pack()
	if err != nil {
		r.Error = "encode-dns"
		return r
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	c, err := d.DialContext(ctx, "udp", server)
	cancel()
	if err != nil {
		r.Error = errorClass(err)
		return r
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		r.Error = errorClass(err)
		return r
	}
	if _, err := c.Write(query); err != nil {
		r.Error = errorClass(err)
		return r
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		r.Error = errorClass(err)
		return r
	}
	var response dnsmessage.Message
	if err := response.Unpack(buf[:n]); err != nil {
		r.Error = "invalid-dns-response"
		return r
	}
	if response.ID != id || !response.Response || response.Truncated || response.RCode != dnsmessage.RCodeSuccess || len(response.Questions) != 1 || response.Questions[0] != question {
		r.Error = "dns-response-validation"
		return r
	}
	r.Answers = len(response.Answers)
	r.Bytes = int64(n)
	r.OK = r.Answers > 0
	if !r.OK {
		r.Error = "dns-no-answers"
	}
	return r
}

func main() {
	logger.Logger.SetOutput(io.Discard)
	// Never emit library errors. They can contain the complete credential URI.
	timer := time.AfterFunc(65*time.Second, func() {
		_, _ = io.WriteString(os.Stdout, "{\"ok\":false,\"error\":\"probe-timeout\"}\n")
		os.Exit(2)
	})
	defer timer.Stop()
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 65536))
	decoder.DisallowUnknownFields()
	var in input
	var r report
	if err := decoder.Decode(&in); err != nil {
		r = report{Failed: 1, Results: []result{{Check: "input", Error: "invalid-json"}}}
	} else {
		r = run(in)
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
	if !r.OK {
		os.Exit(1)
	}
}
