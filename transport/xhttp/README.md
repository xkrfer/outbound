# XHTTP over HTTP/2

This transport implements Xray's HTTP/2 stream-one, stream-up, and packet-up over TLS or authenticated REALITY. VLESS framing, including ordinary VLESS UDP, remains in `protocol/vless`. Stream-up pairs a download GET with a streaming POST. Packet-up pairs a GET with bounded sequential POSTs numbered from zero. Both split modes share one session identifier and cancellation owner across requests. Upload-response padding is drained separately from application downloads.

The VLESS link accepts `type=xhttp`, empty `flow`, and `mode=stream-one|stream-up|packet-up|auto`. Omitted mode and `auto` select stream-one with REALITY and packet-up with TLS. Separate `downloadSettings` remains unsupported and is rejected, including with auto. HTTP/1.1, HTTP/3, custom headers, alternate metadata/data placement, and other unimplemented options return configuration errors. `extra.headers={}` is accepted.

Packet-up accepts `extra.scMaxEachPostBytes` and `extra.scMinPostsIntervalMs` as integers or inclusive integer ranges. Defaults are 1,000,000 bytes and 30 ms. As in Xray, zero selects the default; a byte range starting at zero is invalid, while a non-default interval range starting at zero disables pacing. One worker owns a bounded batch, coalesces writes during the minimum interval, waits for each POST acknowledgement, and never retries ambiguous delivery. These options are rejected in modes where they would have no effect.

Supported reuse settings in `extra`:

```json
{"xmux":{"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","maxConnections":3}}
```

Request and age limits accept nonnegative integers or inclusive integer ranges. Zero disables the corresponding rotation limit. `maxConnections` is a positive integer, defaulting to one for stream-one and two for stream-up/packet-up. Without XMUX settings there is no request or age limit.

The pool belongs to one dialer and never shares sockets across encoded networks. Every HTTP request consumes a request budget, including GET and each upload POST. Its lease covers both request upload and response consumption. Request exhaustion and age expiry retire connections without aborting existing streams. Retiring connections count against the physical bound.

Every split mode reserves one physical slot for upload requests and uses the remaining slots for GETs, even without rotation. This prevents GETs from consuming the peer's entire stream capacity and starving their own POSTs. It also lets packet POSTs rotate while a retired GET remains active. Split modes require `maxConnections >= 2`; an explicit value of one is rejected during configuration parsing. Within each partition the pool fills available slots before choosing an eligible connection. Admission respects the peer's stream limit and waits when that partition's retired connections are still active. With a one-stream peer and two physical slots, one split session can progress while a second dial queues until the first closes.

Closing the dialer cancels setup and stops new logical sessions. Established packet-up sessions may continue acquiring upload requests, including rotating sockets, until those sessions close. Their upload pool stays owned until then. Other idle sockets are closed and active requests drain. The caller's base dialer is never closed.

Each session owns its request context and deadline-capable pipes. Canceling the dial context after success does not cancel the session. Read/write deadlines can expire and reset without losing the accepted prefix of a partial write. `CloseWrite` sends request EOF in streaming modes while preserving response reads. Packet-up drains accepted batches but has no wire EOF signal; its GET remains open until peer completion or `Close`. `Close` cancels the session's requests without closing siblings. The connection exposes no raw-socket unwrap capability.

`support-x25519mlkem768` is a REALITY policy. Absence preserves adaptive compatibility, `true` requires a usable hybrid ClientHello without classical fallback, and `false` removes the hybrid group without switching back. Incompatible fingerprints fail by name. Ordinary TLS requires negotiated `h2`; authenticated REALITY also accepts its empty ALPN result when the hello offered H2, matching Xray's explicit H2 selection.

Wire references are Xray `transport/internet/splithttp/{config,client,dialer,mux,xpadding,hub}.go` at `61fc41d27e4ec44d742e16100791be4884024f11` and release `v26.11.9` (`676eaf6`). Path normalization treats the configured path literally, separates its query, and adds leading/trailing slashes. Split requests append the session and packet requests append the decimal sequence. Streaming POSTs include `Content-Type: application/grpc`, without gRPC message framing. All requests include Referer query padding.

## Verification

```sh
go test -race ./dialer/v2ray ./transport/tls ./transport/xhttp ./protocol/vless ./dialer ./netproxy -timeout 180s
go vet ./dialer/v2ray ./transport/tls ./transport/xhttp ./protocol/vless ./dialer ./netproxy
```

The portable fixture in `integration/xhttp` was run against Xray 26.11.9 with:

```sh
XRAY_BIN=/absolute/path/to/xray INTEROP_MODES=stream-one,stream-up,packet-up \
  go test -race -count=1 -v ./integration/xhttp \
  -run '^TestOutbound$|^TestOutboundRejects$' -timeout 180s
```

All three modes passed TCP payloads, cancellation immediately after dial, peer EOF, concurrent sessions, UDP datagrams of 1/512/1200 bytes, read/write deadline resets, and negative key/UUID/fingerprint/explicit-false cases. The hybrid-only cover target and Xray authentication establish actual hybrid REALITY interoperability. Additional TLS, auto-selection, range, and rotation gates are documented in [the fixture README](../../integration/xhttp/README.md).

The optional `INTEROP_CLIENT_HALF_CLOSE=1` test failed with an empty response from a target that waits for TCP FIN. Xray 26.11.9's freedom request-copy path does not forward request EOF with TCP `CloseWrite`; it closes the socket when the session ends. The local H2 tests verify that this client's request EOF preserves response data, including an EOF-dependent HTTP response. End-to-end TCP FIN-dependent protocols remain limited by that Xray behavior.

One early race run failed in the pre-existing VLESS TLS relay test during bulk transfer. Its isolated rerun and subsequent complete targeted race runs passed. No real-node result is claimed here; the lead owns that check and dae integration.
