# XHTTP over HTTP/2

This transport implements Xray's HTTP/2 stream-one POST and paired stream-up GET/POST over TLS or authenticated REALITY. VLESS framing, including ordinary VLESS UDP, remains in `protocol/vless`. Stream-up shares a session identifier across both requests and drains upload-response padding separately from application downloads.

The VLESS link accepts `type=xhttp`, empty `flow`, and `mode=stream-one|stream-up`. Omitted mode or `auto` is accepted only with REALITY, where Xray selects stream-one. Other modes, separate download settings, custom headers, and unimplemented options return configuration errors. `extra.headers={}` is accepted.

Supported reuse settings in `extra`:

```json
{"xmux":{"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","maxConnections":3}}
```

Request and age limits accept nonnegative integers or inclusive integer ranges. Zero disables the corresponding rotation limit. `maxConnections` is a positive integer. Without XMUX settings the dialer uses one reusable connection with no request or age limit.

The pool belongs to one dialer and never shares sockets across encoded networks. A new dial fills the pool up to its bound before choosing an eligible connection. Request exhaustion and age expiry retire connections without aborting existing streams. Retiring connections count against the physical bound, so admission waits for their leases to drain rather than temporarily exceeding `maxConnections`. Closing the dialer cancels setup, stops admission, closes idle sockets, and drains established leases. It does not close its caller's base dialer.

Each stream owns its HTTP request context and deadline-capable pipes. Canceling the dial context after success does not cancel the stream. `CloseWrite` sends request EOF while preserving response reads. `Close` cancels only that stream. The connection exposes no raw-socket unwrap capability.

`support-x25519mlkem768` is a REALITY policy. Absence preserves adaptive compatibility, `true` requires a usable hybrid ClientHello without classical fallback, and `false` removes the hybrid group without switching back. Incompatible fingerprints fail by name. Ordinary TLS requires negotiated `h2`; authenticated REALITY also accepts its empty ALPN result when the hello offered H2, matching Xray's explicit H2 selection.

Wire references are Xray `transport/internet/splithttp/{config,dialer,mux,xpadding,hub}.go` at `61fc41d27e4ec44d742e16100791be4884024f11` and release `v26.11.9` (`676eaf6`). Path normalization treats the configured path literally, separates its query, and adds leading/trailing slashes. Requests include `Content-Type: application/grpc` and Referer query padding, without gRPC message framing.

## Verification

```sh
go test -race ./dialer/v2ray ./transport/tls ./transport/xhttp ./protocol/vless ./dialer ./netproxy -timeout 180s
go vet ./dialer/v2ray ./transport/tls ./transport/xhttp ./protocol/vless ./dialer ./netproxy
```

The independent sibling `interop` module was run against Xray 26.11.9 with:

```sh
XRAY_BIN=../xray/xray go test -race -count=1 -v -run '^TestOutbound$|^TestOutboundRejects$' -timeout 90s
```

It passed TCP payloads, cancellation immediately after dial, peer EOF, concurrent streams, UDP datagrams of 1/512/1200 bytes, read deadlines, and negative key/UUID/fingerprint/explicit-false cases. The hybrid-only cover target and Xray authentication establish actual hybrid REALITY interoperability.

The optional `INTEROP_CLIENT_HALF_CLOSE=1` test failed with an empty response from a target that waits for TCP FIN. Xray 26.11.9's freedom request-copy path does not forward request EOF with TCP `CloseWrite`; it closes the socket when the session ends. The local H2 tests verify that this client's request EOF preserves response data, including an EOF-dependent HTTP response. End-to-end TCP FIN-dependent protocols remain limited by that Xray behavior.

One early race run failed in the pre-existing VLESS TLS relay test during bulk transfer. Its isolated rerun and subsequent complete targeted race runs passed. No real-node result is claimed here; the lead owns that check and dae integration.
