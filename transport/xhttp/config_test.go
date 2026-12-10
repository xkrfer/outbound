package xhttp

import (
	"net/http"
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
		c := open(t, d, "tcp")
		c.Close()
		if got := <-seen; got != tc.want {
			t.Fatalf("path %q: got %q want %q", tc.path, got, tc.want)
		}
	}
}
