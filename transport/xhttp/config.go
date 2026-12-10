package xhttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"strconv"
	"strings"
)

type Range struct{ Min, Max int }

func (r Range) pick() int {
	return r.Min + int(rand.Int64N(int64(r.Max)-int64(r.Min)+1))
}

func (r *Range) UnmarshalJSON(b []byte) error {
	var s string
	if len(b) > 0 && b[0] == '"' {
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
	} else {
		s = string(b)
	}
	parts := strings.Split(s, "-")
	if len(parts) < 1 || len(parts) > 2 {
		return fmt.Errorf("invalid integer range %q", s)
	}
	lo, err := strconv.ParseUint(parts[0], 10, 31)
	if err != nil {
		return fmt.Errorf("invalid integer range %q", s)
	}
	hi := lo
	if len(parts) == 2 {
		hi, err = strconv.ParseUint(parts[1], 10, 31)
	}
	if err != nil || hi < lo {
		return fmt.Errorf("invalid integer range %q", s)
	}
	*r = Range{int(lo), int(hi)}
	return nil
}

type XMUX struct {
	HMaxRequestTimes Range `json:"hMaxRequestTimes"`
	HMaxReusableSecs Range `json:"hMaxReusableSecs"`
	MaxConnections   int   `json:"maxConnections"`
}

type Mode uint8

const (
	StreamOne Mode = iota + 1
	StreamUp
	PacketUp
)

// Config is normalized once at the link boundary and contains only a concrete mode.
type Config struct {
	url  url.URL
	xmux XMUX
	mode Mode
}

func ParseConfig(mode, authority, path, extra string, reality bool) (Config, error) {
	var c Config
	switch mode {
	case "", "auto":
		if !reality {
			return c, fmt.Errorf("xhttp: auto selects unsupported packet-up without REALITY; use stream-one")
		}
		c.mode = StreamOne
	case "stream-one":
		c.mode = StreamOne
	case "stream-up":
		c.mode = StreamUp
	default:
		return c, fmt.Errorf("xhttp: unsupported mode %q", mode)
	}
	if authority == "" || strings.ContainsAny(authority, "/?#@ \t\r\n") {
		return c, fmt.Errorf("xhttp: invalid authority %q", authority)
	}
	base, query, _ := strings.Cut(path, "?")
	if !strings.HasPrefix(base, "/") {
		base = "/" + base
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	c.url = url.URL{Scheme: "https", Host: authority, Path: base, RawQuery: query}
	c.xmux.MaxConnections = 1
	if extra != "" {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(extra), &fields); err != nil || fields == nil {
			return c, fmt.Errorf("xhttp: extra must be a JSON object")
		}
		for key, raw := range fields {
			switch key {
			case "headers":
				var headers map[string]string
				if err := json.Unmarshal(raw, &headers); err != nil || headers == nil || len(headers) != 0 {
					return c, fmt.Errorf("xhttp: only empty extra.headers is supported")
				}
			case "xmux":
				if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
					return c, fmt.Errorf("xhttp: xmux must be an object")
				}
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&c.xmux); err != nil {
					return c, fmt.Errorf("xhttp: xmux: %w", err)
				}
				if c.xmux.MaxConnections < 1 {
					return c, fmt.Errorf("xhttp: maxConnections must be positive")
				}
			default:
				return c, fmt.Errorf("xhttp: unsupported extra field %q", key)
			}
		}
	}
	return c, nil
}
