package xhttp

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

func TestStreamUpPairingPaddingAndHalfClose(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	defer writer.Close()
	paths := make(chan string, 2)
	d, _ := fixture(t, "", func(w http.ResponseWriter, r *http.Request) {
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
	d.config.mode = StreamUp
	c := open(t, d, "tcp")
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
