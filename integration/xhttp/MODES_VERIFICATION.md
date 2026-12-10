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

Exit 0. All eight enabled suites passed: `TestOfficialXray`, `TestOutbound`, `TestOutboundRejects`, `TestTLSModesAndAuto`, `TestRealityAuto`, `TestPacketUpRangesAndRotation`, `TestProbeFixture`, and `TestProbeRedaction`. Package result: `ok`, 37.499s including the race runtime. This is verification duration, not a throughput measurement.

The REALITY cases use Chrome, an empty short ID, explicit ML-KEM, and the requested XMUX settings `600-900`, `1800-3000`, and three connections. Payload, cancellation-after-dial, peer EOF, concurrent sessions, UDP, and read/write deadline reset checks passed. TLS auto was checked against packet-up-only peers; REALITY auto was checked against stream-one-only peers. The TLS fixture explicitly disables certificate authentication for its ephemeral certificate.

The range/rotation test passed 2,250,000 payload bytes with 4096-8192-byte POSTs, 1-2 ms configured pacing, a two-request budget, and two physical slots. It then passed uploads after owner shutdown. Local tests separately assert the physical bound, request sequence, body lengths, partial-write reset, padding drain, no packet EOF, and cleanup on upload setup failure.

Optional destination-FIN and 8192-byte UDP diagnostics remain outside the supported contract, as documented in `README.md`.

## Local concurrency checks

```sh
go test -race ./dialer/v2ray ./transport/tls ./transport/xhttp \
  ./protocol/vless ./dialer ./netproxy -timeout 180s
go vet ./dialer/v2ray ./transport/tls ./transport/xhttp \
  ./protocol/vless ./dialer ./netproxy ./integration/xhttp ./cmd/xhttp-probe
go test -race ./transport/xhttp \
  -run 'TestPoolConcurrentLastPeerSlot|TestPoolResetAckReleasesPeerCapacity|TestPoolSaturatedWaiterCancellation|TestResponseFailureAndSiblingIsolation' \
  -count=50 -timeout 120s
go test -race ./transport/xhttp -run 'TestPacketUp|TestStreamUp' -count=10 -timeout 120s
```

All final commands exited 0. One earlier broad run hit the known baseline `TestE2EVlessVisionTCPRelayOverTLS` bulk-transfer timeout. Its isolated rerun and the subsequent complete targeted run passed. No race detector findings were reported.

## Merge notes

- `633c67e` adds stream-up, lease-owning HTTP bodies, and the failure-cleanup ordering also fixed independently by parent commit `cb7d0fd`.
- `a867b09` adds packet-up, concrete auto resolution, and pool role/session ownership. It changes `acquire` to take a pool role, partitions rotating split pools into download slots plus one upload slot, and lets established packet sessions acquire requests after owner shutdown.
- Parent fixes `a6d9557`, `cc5bbb8`, and `e665639` were incorporated as `e691de8`, `decee6b`, and `63b698a`. The capacity-fix conflict was only adjacent eligibility-loop context. Preserve `StrictMaxConcurrentStreams: true`, all three capacity regression tests, and role filtering when merging onto the parent's branch.
- The remaining follow-up adds TLS/auto/range interoperability coverage, setup-failure coverage, and Xray's zero-start interval-range semantics.

## Supported boundary

All three transfer modes over HTTP/2, TLS or REALITY, existing VLESS TCP/UDP framing, explicit ML-KEM, default Referer padding, path session/sequence metadata, bounded sequential packet uploads, and the documented XMUX/range settings are supported.

Independent download settings, HTTP/1.1, HTTP/3, custom headers beyond `{}`, custom padding/metadata/data placement, and other undeclared extras are rejected. Split modes with request/age rotation require at least two physical slots; one slot cannot rotate while retaining its download GET. Packet-up `CloseWrite` drains accepted data without inventing an EOF packet. Destination TCP-FIN propagation remains limited by Xray's freedom path.

Model the Domain selected concrete immutable modes, a session owner, and request leases. Prove It Works selected actual Xray controls and the portable rerunnable gate instead of mock-only completion. Their leaf instructions were read during implementation.
