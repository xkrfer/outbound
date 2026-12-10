# Verify XHTTP against Xray

Run these commands from the outbound repository root. Use an official Xray binary for your host architecture. The fixture was verified with Xray 26.11.9, commit `676eaf6`, on darwin/arm64. Xray is an external executable, not a Go dependency.

## Release gate

Build a native probe outside the repository, then run the official baseline, outbound positive and negative checks, and probe checks under the race detector.

```sh
probe_dir=$(mktemp -d)
go build -race -trimpath -o "$probe_dir/xhttp-probe" ./cmd/xhttp-probe
XRAY_BIN=/absolute/path/to/xray INTEROP_PROBE_BIN="$probe_dir/xhttp-probe" \
  INTEROP_MODES=stream-one,stream-up,packet-up,auto \
  go test -race -count=1 -v ./integration/xhttp -timeout 180s
```

All three transfer modes are supported over HTTP/2. REALITY `auto` selects stream-one and TLS `auto` selects packet-up. Separate download settings remain unsupported. To exercise only Xray's baseline for the split modes, run:

```sh
XRAY_BIN=/absolute/path/to/xray INTEROP_MODES=packet-up,stream-up \
  go test -count=1 -v ./integration/xhttp -run '^TestOfficialXray$' -timeout 90s
```

Without `XRAY_BIN`, Xray integration tests intentionally skip. Without `INTEROP_PROBE_BIN`, probe tests skip. A release run must set both variables as above. A nonempty bad executable path fails. Use absolute paths because `go test` runs in the package directory. `INTEROP_MODES` defaults to `stream-one`.

Select `-run '^TestOutbound$'`, `'^TestOutboundRejects$'`, `'^TestProbeFixture$'`, or `'^TestProbeRedaction$'` to rerun one suite. Set `INTEROP_VERBOSE_LOGS=1` for Xray logs on success. Failures include Xray logs automatically.

## Fixture contract

The fixture starts real Xray processes and local TCP, UDP, DNS, and TLS targets. UUIDs, X25519 keys, and TLS certificates are generated for each run. Temporary configurations use mode `0600`. No node credentials or network services outside loopback are needed.

The cover target requires TLS 1.3, ALPN `h2`, and `X25519MLKEM768`. Clients use VLESS, REALITY, the Chrome fingerprint, empty short ID, and `/xhttp`. Outbound explicitly enables `support-x25519mlkem768=true`. XMUX uses `hMaxRequestTimes=600-900`, `hMaxReusableSecs=1800-3000`, and `maxConnections=3`. The server's freedom rules allow loopback, which Xray 26.11.9 otherwise blocks by default.

Shared behavior checks cover TCP payloads, cancellation immediately after dial, peer EOF, eight concurrent connections, UDP datagrams of 1/512/1200 bytes, and expired read/write deadlines followed by clearing the deadline and exchanging more payload. Negative checks require a successful positive control before rejecting a wrong key, wrong UUID, incompatible fingerprint, and explicit ML-KEM false against the hybrid-only target.

`TestTLSModesAndAuto` applies these behavior checks to all three TLS/H2 modes and both automatic-mode spellings against a server restricted to the expected concrete mode. Its ephemeral certificate is explicitly allowed without certificate authentication. `TestRealityAuto` checks both automatic spellings against a stream-one-only server. `TestPacketUpRangesAndRotation` transfers 2,250,000 bytes using bounded 4096-8192-byte POSTs and a two-request rotation budget, then verifies uploads continue after dialer-owner shutdown. These tests do not need the native probe.

```sh
XRAY_BIN=/absolute/path/to/xray go test -race -count=1 -v ./integration/xhttp \
  -run '^TestTLSModesAndAuto$|^TestRealityAuto$|^TestPacketUpRangesAndRotation$' -timeout 180s
```

The official client adapter uses SOCKS5 for TCP and a dokodemo-door forward for UDP. Xray's official client uses its default XUDP encoding. Outbound uses its VLESS UDP framing. Both must deliver the expected datagrams.

## Half-close limitation

The opt-in `client-half-close` case sends `body`, calls `CloseWrite`, and expects the destination to receive TCP FIN before returning `after-fin:body`. Against Xray 26.11.9, the diagnostic fails to receive that response. The observed run ended with an empty response after the peer closed the connection. This end-to-end destination-FIN contract is not supported by that peer path.

In Xray's [`freedom.Handler.Process`](https://github.com/XTLS/Xray-core/blob/676eaf6/proxy/freedom/freedom.go), `requestDone` returns after copying upload data and switches to the downlink-only timeout. It does not call the destination connection's `CloseWrite`. The connection is fully closed when `Process` returns. An HTTP upload EOF therefore does not cause an immediate destination TCP FIN. The official SOCKS adapter also does not expose `CloseWrite`, so it cannot establish this contract as an official-client baseline.

Outbound's local HTTP/2 `TestHalfCloseAndDeadlineReset` verifies upload-end and continued response reads independently. That transport-level behavior does not prove end-to-end TCP FIN propagation through Xray. Peer EOF remains in the default real-Xray suite.

Stream-up's local `TestStreamUpPairingPaddingAndHalfClose` also drains a large upload-padding response before checking the final download. Packet-up has no wire upload-EOF signal. `CloseWrite` drains accepted batches and keeps its download GET open; applications must close the session to terminate it if the peer does not finish.

Preserve the failing diagnostic with:

```sh
XRAY_BIN=/absolute/path/to/xray INTEROP_CLIENT_HALF_CLOSE=1 \
  go test -count=1 -v ./integration/xhttp \
  -run '^TestOutbound$/stream-one/client-half-close$' -timeout 30s
go test -race -count=1 ./transport/xhttp -run '^TestHalfCloseAndDeadlineReset$'
```

`INTEROP_LARGE_UDP=1` adds an 8192-byte datagram diagnostic. That size timed out through the official Xray client and is not part of the default contract.

## Run the credential-safe probe

Build for the destination host. For Linux amd64:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -o "$probe_dir/xhttp-probe-linux-amd64" ./cmd/xhttp-probe
```

Send one JSON object through stdin with `link`, `tcp_url`, and `udp_server`. `link` is the node URI, `tcp_url` is an HTTPS URL, and `udp_server` is a DNS server address with a port. Keep credentials out of command arguments and logs.

The optional `ca_file` field names a PEM file on the probe host. It adds HTTPS target trust anchors to the system root pool. Omit it for normal system-root validation. Hostname and certificate validation remain enabled. Invalid or unreadable files fail with fixed error classes. Explicit loading avoids platform-dependent `SSL_CERT_FILE` behavior, including older macOS Go compatibility defaults. It does not configure REALITY authentication.

The probe runs one serial and three concurrent HTTPS requests, then a UDP DNS query for the HTTPS hostname. It cancels each dial context after dial returns, disables outer HTTP keep-alive, and does not follow redirects. The body count is capped at 1 MiB per response.

Output contains JSON counts, HTTP status codes, and fixed error classes. It excludes input values, URIs, arbitrary library errors, response bodies, and DNS answer addresses. Library logging is disabled. Exit codes are 0 for five passing checks, 1 for failure, and 2 for the 65-second process timeout. Rebuild after outbound changes.

`TestProbeFixture` requires all five successes with explicit CA trust and four certificate rejections without it. Both paths check output for leaked fixture inputs. `TestProbeRedaction` checks malformed JSON, construction errors, and unreadable or invalid CA files through the native executable.
