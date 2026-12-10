package tls

import (
	"fmt"
	"net/url"

	utls "github.com/refraction-networking/utls"
)

type MLKEMPolicy uint8

const (
	MLKEMAuto MLKEMPolicy = iota
	MLKEMEnabled
	MLKEMDisabled
)

const MLKEMParameter = "support-x25519mlkem768"

func ParseMLKEMPolicy(q url.Values) (MLKEMPolicy, error) {
	values, present := q[MLKEMParameter]
	if !present {
		return MLKEMAuto, nil
	}
	if len(values) == 1 {
		switch values[0] {
		case "true":
			return MLKEMEnabled, nil
		case "false":
			return MLKEMDisabled, nil
		}
	}
	return MLKEMAuto, fmt.Errorf("%s must be one true or false value", MLKEMParameter)
}

func (p MLKEMPolicy) SetQuery(q url.Values) {
	switch p {
	case MLKEMEnabled:
		q.Set(MLKEMParameter, "true")
	case MLKEMDisabled:
		q.Set(MLKEMParameter, "false")
	}
}

func requireHybridHello(c *utls.UConn) error {
	h := c.HandshakeState.Hello
	last := -1
	hybrid := false
	for _, share := range h.KeyShares {
		index := -1
		for i, group := range h.SupportedCurves {
			if group == share.Group {
				index = i
				break
			}
		}
		if index <= last {
			return fmt.Errorf("key shares are not in supported group order")
		}
		last = index
		if share.Group == utls.X25519MLKEM768 && len(share.Data) == 1216 {
			hybrid = true
		}
	}
	keys := c.HandshakeState.State13.KeyShareKeys
	if !hybrid || keys == nil || keys.Mlkem == nil || keys.MlkemEcdhe == nil {
		return fmt.Errorf("missing usable X25519MLKEM768 key share")
	}
	return nil
}
