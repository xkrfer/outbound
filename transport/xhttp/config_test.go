package xhttp

import (
	"net/http"
	"strings"
	"testing"
)

func TestNormalizedRequestURL(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"", "/"},
		{"nested/path?token=a%2Bb", "/nested/path/?token=a%2Bb"},
		{"/xhttp/", "/xhttp/"},
		{"/literal%2Fpath", "/literal%252Fpath/"},
	} {
		seen := make(chan string, 1)
		d, _ := fixturePath(t, tc.path, "", func(w http.ResponseWriter, r *http.Request) {
			seen <- r.URL.RequestURI()
			echoHandler(w, r)
		})
		c := dialWithCanceledContext(t, d, "tcp")
		c.Close()
		if got := <-seen; got != tc.want {
			t.Fatalf("path %q: got %q want %q", tc.path, got, tc.want)
		}
	}
}

func TestSplitModeRejectsOneConnection(t *testing.T) {
	for _, mode := range []string{"stream-up", "packet-up", "auto", ""} {
		for _, reality := range []bool{false, true} {
			if reality && (mode == "auto" || mode == "") {
				continue
			}
			_, err := ParseConfig(mode, "example.com", "/xhttp", `{"xmux":{"maxConnections":1}}`, reality)
			if err == nil || !strings.Contains(err.Error(), "maxConnections >= 2") {
				t.Fatalf("mode=%q reality=%v: want split capacity error, got %v", mode, reality, err)
			}
		}
	}
}

func TestModesAndPacketRanges(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		reality bool
		want    Mode
	}{
		{"", false, PacketUp}, {"auto", false, PacketUp}, {"auto", true, StreamOne}, {"", true, StreamOne},
		{"stream-one", false, StreamOne}, {"stream-up", true, StreamUp}, {"packet-up", true, PacketUp},
	} {
		c, err := ParseConfig(tc.mode, "example.com", "/xhttp", "", tc.reality)
		if err != nil || c.mode != tc.want {
			t.Fatalf("%+v: %v mode=%v", tc, err, c.mode)
		}
	}
	for _, extra := range []string{"", `{"scMaxEachPostBytes":0,"scMinPostsIntervalMs":0}`} {
		c, err := ParseConfig("packet-up", "example.com", "", extra, false)
		if err != nil || c.postBytes != (Range{1000000, 1000000}) || c.postInterval != (Range{30, 30}) {
			t.Fatalf("defaults: %+v %v", c, err)
		}
	}
	c, err := ParseConfig("packet-up", "example.com", "", `{"scMaxEachPostBytes":"1024-4096","scMinPostsIntervalMs":"5-10"}`, false)
	if err != nil || c.postBytes != (Range{1024, 4096}) || c.postInterval != (Range{5, 10}) {
		t.Fatalf("ranges: %+v %v", c, err)
	}
	c, err = ParseConfig("packet-up", "example.com", "", `{"scMinPostsIntervalMs":"0-1"}`, false)
	if err != nil || c.postInterval != (Range{}) {
		t.Fatalf("disabled pacing: %+v %v", c, err)
	}
	for _, extra := range []string{
		`{"scMaxEachPostBytes":"0-2"}`, `{"scMaxEachPostBytes":1.5}`, `{"scMaxEachPostBytes":null}`,
		`{"scMinPostsIntervalMs":-1}`, `{"scMinPostsIntervalMs":"10-5"}`,
		`{"downloadSettings":{}}`, `{"unknown":0}`,
		`{"xmux":{"maxConnections":1,"hMaxRequestTimes":2}}`,
		`{"xmux":{"maxConnections":1,"hMaxReusableSecs":2}}`,
	} {
		if _, err := ParseConfig("packet-up", "example.com", "", extra, false); err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
}
