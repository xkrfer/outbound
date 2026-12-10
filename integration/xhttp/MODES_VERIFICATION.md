# HTTP/2 transfer-mode verification

Goal: extend the verified stream-one transport to stream-up, packet-up, and Xray-compatible auto selection while preserving REALITY, explicit ML-KEM, deadlines, and dialer-owned pooling.

Run date: 2026-12-10. Peer: official Xray 26.11.9, `676eaf6`, darwin/arm64. Wire source: `transport/internet/splithttp` at `61fc41d27e4ec44d742e16100791be4884024f11`.

## Before implementation

The independent fixture failed construction for both missing modes at `e0271fb`. The official Xray client/server control passed both modes. The fixture was then relocated by its owner; subsequent temporary-module runs used a private copy and a replacement pointing only at this worktree. The final run uses the committed portable fixture.

## Final real-peer gate

```sh
go build -race -trimpath -o "$PWD/.interop/xhttp-probe" ./cmd/xhttp-probe
XRAY_BIN="$PWD/../xray/xray" \
INTEROP_PROBE_BIN="$PWD/.interop/xhttp-probe" \
INTEROP_MODES=stream-one,stream-up,packet-up,auto \
  go test -race -count=1 -v ./integration/xhttp -timeout 180s
```

Exit 0 after the upload-capacity fix and native probe rebuild. All eight enabled suites passed: `TestOfficialXray`, `TestOutbound`, `TestOutboundRejects`, `TestTLSModesAndAuto`, `TestRealityAuto`, `TestPacketUpRangesAndRotation`, `TestProbeFixture`, and `TestProbeRedaction`. Package result: `ok`, 37.137s including the race runtime. This is verification duration, not a throughput measurement.

The REALITY cases use Chrome, an empty short ID, explicit ML-KEM, and the requested XMUX settings `600-900`, `1800-3000`, and three connections. Payload, cancellation-after-dial, peer EOF, concurrent sessions, UDP, and read/write deadline reset checks passed. TLS auto was checked against packet-up-only peers; REALITY auto was checked against stream-one-only peers. The TLS fixture explicitly disables certificate authentication for its ephemeral certificate.

The range/rotation test passed 2,250,000 payload bytes with 4096-8192-byte POSTs, 1-2 ms configured pacing, a two-request budget, and two physical slots. It then passed uploads after owner shutdown. Local tests separately assert the physical bound, request sequence, body lengths, partial-write reset, padding drain, no packet EOF, and cleanup on upload setup failure.

Optional destination-FIN and 8192-byte UDP diagnostics remain outside the supported contract, as documented in `README.md`.

## Local concurrency checks

```sh
go test -race -p 1 -count=1 ./dialer/v2ray ./transport/tls ./transport/xhttp \
  ./protocol/vless ./dialer ./netproxy -timeout 180s
go vet ./dialer/v2ray ./transport/tls ./transport/xhttp \
  ./protocol/vless ./dialer ./netproxy ./integration/xhttp ./cmd/xhttp-probe
go test -race ./transport/xhttp \
  -run 'TestSplitMode|TestStreamOneDefaultConnectionReuse|TestPoolConcurrentLastPeerSlot|TestPoolResetAckReleasesPeerCapacity|TestPoolSaturatedWaiterCancellation|TestResponseFailureAndSiblingIsolation' \
  -count=10 -timeout 120s
go test -race ./transport/xhttp -run 'TestPacketUp|TestStreamUp' -count=10 -timeout 120s
```

All commands above exited 0. Two earlier parallel-package runs hit VLESS TLS bulk-transfer timeouts, first in `TestE2EVlessVisionTCPRelayOverTLS` and then in `TestE2EVlessOverTLSRelayTwoUUIDs`. The isolated Vision rerun and the complete targeted run with `-p 1` passed. No race detector findings were reported.

## Nonrotating upload-capacity regression

At `44d420f`, the independent TLS/H2 reproducer failed five starvation cases under `-race` and passed both rotating partition controls. The source enabled the download/upload partition only when request or age rotation was configured. Nonrotating GETs could consume all peer stream slots and prevent the POSTs needed to complete those GETs. Raising the physical cap to two without partitioning did not fix this dependency.

`transport/xhttp/split_capacity_test.go` exercises the public dial/read/write/close interfaces against a TLS/H2 peer with explicit stream limits. Both split modes exchange data on exactly two role-separated sockets with a one-stream peer, using defaults or explicit `maxConnections=2` without rotation. At peer limit two, two established packet GETs can upload, and two concurrent stream-up GET setups can both establish POSTs and exchange data. TLS auto and omitted mode are covered. At peer limit one, the first session exchanges data while a second dial queues; closing the first admits the second without opening a third socket. Stream-one still shares its default single socket. The parse-boundary regression rejects explicit `maxConnections=1` for split modes.

The new tests failed on the original source gate and passed after the config-only runtime change. They and the existing last-slot, reset-ACK, cancellation, and sibling-isolation tests passed ten runs under `-race`. The packet/stream lifecycle tests also passed ten runs, including request/age rotation and packet uploads after owner shutdown. The Xray suite above remains the real-peer interoperability gate; the low-stream-limit tests establish nonrotating capacity progress separately.

## Merge notes

- `633c67e` adds stream-up, lease-owning HTTP bodies, and the failure-cleanup ordering also fixed independently by parent commit `cb7d0fd`.
- `a867b09` adds packet-up, concrete auto resolution, and pool role/session ownership. It changes `acquire` to take a pool role and lets established packet sessions acquire requests after owner shutdown. The upload-capacity fix enables its download/upload partition for every split mode, defaults those modes to two physical slots, and rejects an explicit single slot.
- Parent fixes `a6d9557`, `cc5bbb8`, and `e665639` were incorporated as `e691de8`, `decee6b`, and `63b698a`. The capacity-fix conflict was only adjacent eligibility-loop context. Preserve `StrictMaxConcurrentStreams: true`, all three capacity regression tests, and role filtering when merging onto the parent's branch.
- The remaining follow-up adds TLS/auto/range interoperability coverage, setup-failure coverage, and Xray's zero-start interval-range semantics.

## Supported boundary

All three transfer modes over HTTP/2, TLS or REALITY, existing VLESS TCP/UDP framing, explicit ML-KEM, default Referer padding, path session/sequence metadata, bounded sequential packet uploads, and the documented XMUX/range settings are supported.

Independent download settings, HTTP/1.1, HTTP/3, custom headers beyond `{}`, custom padding/metadata/data placement, and other undeclared extras are rejected. Every split mode requires at least two physical slots and reserves one for uploads, regardless of rotation. The default is two slots for split modes and one for stream-one. Peer stream limits and the declared physical cap still apply; a second split session may queue when the peer permits only one stream per socket. Packet-up `CloseWrite` drains accepted data without inventing an EOF packet. Destination TCP-FIN propagation remains limited by Xray's freedom path.

Model the Domain selected concrete immutable modes, a session owner, and request leases. Prove It Works selected actual Xray controls and the portable rerunnable gate instead of mock-only completion. Their leaf instructions were read during implementation.
