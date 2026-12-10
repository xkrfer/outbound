package tls

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"testing"
)

func TestRealityIdentityValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field string
		value string
		valid bool
	}{
		{"short-public-key", "pbk", "invalid", false},
		{"empty-public-key", "pbk", "", false},
		{"long-public-key", "pbk", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 33)), false},
		{"malformed-public-key", "pbk", "!not-base64!", false},
		{"empty-short-id", "sid", "", true},
		{"short-id", "sid", "ab", true},
		{"full-short-id", "sid", "0123456789abcdef", true},
		{"long-short-id", "sid", "0123456789abcdef01", false},
		{"odd-short-id", "sid", "abc", false},
		{"malformed-short-id", "sid", "zz", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(realityTestLink(t, "/"))
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			q.Set(tc.field, tc.value)
			u.RawQuery = q.Encode()
			_, err = NewReality(u.String(), &helloDialer{})
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, constructor error=%v", tc.valid, err)
			}
		})
	}
}
