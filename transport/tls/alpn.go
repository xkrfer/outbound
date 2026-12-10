package tls

import (
	gotls "crypto/tls"
	"fmt"

	"github.com/daeuniverse/outbound/netproxy"
	utls "github.com/refraction-networking/utls"
)

func NegotiatedProtocol(c netproxy.Conn) (string, error) {
	switch c := netproxy.UnwrapIntrinsicConn(c).(type) {
	case *gotls.Conn:
		return c.ConnectionState().NegotiatedProtocol, nil
	case *utls.UConn:
		return c.ConnectionState().NegotiatedProtocol, nil
	case *RealityUConn:
		return c.ConnectionState().NegotiatedProtocol, nil
	default:
		return "", fmt.Errorf("cannot inspect TLS ALPN on %T", c)
	}
}

func RequireHTTP2(c netproxy.Conn) error {
	protocol, err := NegotiatedProtocol(c)
	if err != nil {
		return err
	}
	if protocol == "h2" {
		return nil
	}
	// Xray's REALITY server omits ALPN in its authenticated handshake.
	// splithttp selects H2 explicitly for REALITY, unlike ordinary TLS.
	if r, ok := netproxy.UnwrapIntrinsicConn(c).(*RealityUConn); ok && r.Verified && protocol == "" {
		for _, offered := range r.HandshakeState.Hello.AlpnProtocols {
			if offered == "h2" {
				return nil
			}
		}
	}
	return fmt.Errorf("negotiated ALPN %q, require h2", protocol)
}

func setUTLSALPN(c *utls.UConn, protocols []string) error {
	if len(protocols) == 0 {
		return nil
	}
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	found := false
	for _, ext := range c.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = append([]string(nil), protocols...)
			found = true
		}
	}
	if !found {
		c.Extensions = append(c.Extensions, &utls.ALPNExtension{AlpnProtocols: append([]string(nil), protocols...)})
	}
	return c.BuildHandshakeState()
}
