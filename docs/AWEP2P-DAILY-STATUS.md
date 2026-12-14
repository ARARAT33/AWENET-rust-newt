# AWEP2P Daily Engineering Status — updated 2026-12-14

## Latest verified main state

- Default branch: main; audited head: 38fd3ae20ec228d76dfb317d7836a239fb77383e.
- Shared stream-200 payload demultiplexing is now implemented and compiled/tested in Linux and Windows Workspace CI. It repairs the earlier unconditional consensus-dispatch consumption, but does not complete remote storage.
- Workspace CI #49282357873 (https://github.com/ARARAT33/AWENET/actions/runs/49282357873) passed on Linux and Windows: Linux 663 core tests, Windows 659 core tests, 20 Node tests and 4 product-smoke tests on each platform; format, workspace build, separate product-smoke command, Clippy, architecture and frontend contracts passed. All 7 UI contract tests passed.
- Cross-platform package build #49286594896 (https://github.com/ARARAT33/AWENET/actions/runs/49286594896) passed for Linux x64/arm64, Windows x64, macOS Intel/Apple Silicon and Android APK/AAB. No clean-device installation is claimed.
- Security Audit #49282357764 (https://github.com/ARARAT33/AWENET/actions/runs/49282357764) remains failed on RUSTSEC-2026-0620 (curve25519-dalek 4.1.3) and stale Cargo.lock under --locked.
- Three independent Node processes start in the product smoke test, but storage upload/download occurs on node 1 before it is stopped. Remote-only recovery is not proven.
- Main-only policy was followed: 152 branch refs were inspected read-only; no branch or PR was created or used. PR #164 remains a draft and was not used. The branch-protection read API returned 403, so its current setting could not be verified.

## Evidence classification

| Capability | Source-present | Compiled | Unit-tested | Integration-tested | Multi-node-tested | Independent-device-tested | Release-verified |
|---|---|---|---|---|---|---|---|
| Stream-200 payload demux | Yes | Yes | Yes | Runtime dispatcher test pending | No storage proof | No | No |
| Local content-addressed store | Yes | Yes | Yes | Same-node put/get in product smoke | No remote-only proof | No | No |
| Remote storage upload | Yes | Yes | Demux only; ACK contract incomplete | Not proven | Not proven | No | No |
| Remote storage retrieval/repair | Partial runtime path | Yes | No response-routing test | Not proven | Not proven | No | No |
| Network Control / three-node bootstrap | Yes | Yes | Yes | Yes | Yes, control-plane smoke | No | No |
| Messenger E2E runtime | Core crypto primitive only | Yes | Primitive tests | API integration absent | No | No | No |
| Desktop and Android packages | Yes | Build passed | Build checks | Artifact creation only | No | No | No |

“Compiled” and “source-present” are not equivalent to operational readiness. The product-smoke test's three processes validate network/control-plane paths, not remote storage durability.

## Current release blockers

1. The pending-shard map used by /api/storage/get and repair is never populated by the receive dispatcher; incoming StorageShardTransfer messages are stored as unsolicited uploads instead of satisfying a pending remote response.
2. ACK tracking discards the authenticated sender. Request IDs are deterministic hashes with second-resolution inputs, not random one-use CSPRNG values.
3. Upload metadata records planned placements and transport-send counts, not confirmed distinct durable peers. Manifest directory/write errors are ignored and writes are not atomic.
4. Messenger's runtime API still carries plaintext user message content inside hop-encrypted transport and has no recipient durable ACK.
5. Tauri sidecar lifecycle, Android JNI linkage, Windows/Linux service supervision and AWEOS OS-provider integration remain incomplete.
6. The security audit and locked Cargo reproducibility gate remain red.

## Historical architecture consolidation

The original 2026-10-02 architecture baseline is retained below for context.

## Architecture consolidation

This pass keeps the original large AWEP2P architecture but makes its product
boundary explicit. The existing identity, security, protocol, discovery,
routing, storage, replication, repair, namespace, host, store, messenger and
platform modules remain the implementation layers.

A new small product facade, core/src/product.rs, now provides shared types for
resource identity, manifests, capacity, peers, transfers, placement policy and
product snapshots. This is intended to prevent the end-user product from
becoming a collection of disconnected subsystem APIs.

## What is implemented

- Rust workspace and AWE node executable.
- Identity and cryptographic primitives.
- Authenticated transport and replay defenses.
- Peer, discovery and routing primitives.
- Content-addressed storage and replication/repair models.
- Namespace, host/site, Store and Messenger foundations.
- Desktop and platform scaffolding.
- CI workflows.
- Unified product orchestration model with unit tests.

## What still needs end-to-end proof

The following remain release gates rather than claims of completion:

1. Two independently launched nodes connect and reconnect.
2. Discovery finds usable peers without manual configuration.
3. A resource uploads over the real authenticated data path.
4. A remote node durably verifies and stores the received bytes.
5. A resource downloads and reconstructs correctly after interruption.
6. Replica loss is detected and repaired with real bytes.
7. Namespace/site content resolves and retrieves remotely.
8. Store packages are verified and capability boundaries are enforced.
9. Messenger delivery works across independent nodes.
10. Desktop launch, onboarding and clean-machine installation work without a terminal.

## Validation rule

The project is not marked production-ready merely because the source tree has
all architectural modules. The release percentage must move to 100 only after
the acceptance evidence above is actually passing.
