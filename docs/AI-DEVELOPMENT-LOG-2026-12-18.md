# AWENET Engineering Run 61 — 2026-12-18

## Main and concurrent changes

Audited `ARARAT33/AWENET` on the actual default branch `main`. The source
head at audit was
[`768bb9e`](https://github.com/ARARAT33/AWENET/commit/768bb9ee6075845c0109dc72915cae3f2be257ab)
("docs(core): describe the shared crate", 2026-12-17T17:55:49Z).

Eight commits landed on main after the Run 60 audit head (`fccd357`),
none authored by this run:

- `366ae44`, `16fc020`, `b0ea76a`, `f7b5352` — restored the
  `format.yml`, `security-audit.yml`, `core.yml` and
  `cross-platform.yml` workflows (Run 60 priority 1, partially done:
  restoration is source-level; no run results were inspected by this
  audit).
- `1f99538` — removed missing Tauri icon references from CI.
- `475af11` — an automated rustfmt commit authored by
  `github-actions[bot]`. This is direct evidence that the restored
  format workflow actually executed on main.
- `768bb9e` — core crate README documentation.

## What was verified against current main

- `.github/workflows/` now contains `core.yml`, `cross-platform.yml`,
  `format.yml`, `security-audit.yml`. The core workflow declares
  `permissions: contents: read, pull-requests: write`, runs Rust
  validation on ubuntu-24.04 and windows-latest, and validates PR merge
  commits. The security audit workflow runs on push/PR and a weekly
  cron. These are source-level facts from file contents, not run
  results.
- `Cargo.lock` resolves `curve25519-dalek 5.1.0`,
  `ed25519-dalek 3.0.0`, `x25519-dalek 3.0.0`. The vulnerable
  4.x dependency line named in Run 60 is gone from the lockfile. This
  confirms the dependency migration at lock level; compiled and
  cargo-audit evidence for the current SHA is still not observed here.

## What this run changed

Documentation only. The execution container for this run has no
`cargo` or `rustc`, so no Rust source was modified: per the
engineering rules, only reviewed, verifiable work was committed.

- `CHANGELOG.md`: replaced the stale "Known limits" sentence claiming
  "the current main tree has no CI workflow files". The workflow set
  was restored on 2026-12-17 and the format workflow demonstrably
  executed (the `github-actions[bot]` rustfmt commit). Compile, test,
  product-smoke, Clippy and cargo-audit results for the current SHA
  remain not established and are recorded as such.
- `docs/AI-DEVELOPMENT-LOG-2026-12-18.md`: this run record.
- `docs/AI-DEVELOPMENT-LOG.md`: prepended this run's summary entry.

## Findings carried forward (unchanged, still open)

1. No executed CI results (compile, tests, smoke, Clippy, audit) were
   observed for head `768bb9e` in this environment; verify the
   Actions runs on GitHub before treating main as validated.
2. E2E recipient ACK for `awe.messenger.e2e.v1` /
   `awe.messenger.e2e.prekey.v1` is still absent.
3. Persistent replay protection and ciphertext/message-ID binding for
   direct E2E messages are still absent.
4. Prekey consumption still removes the one-time prekey before AEAD
   verification (burn-on-invalid-ciphertext); persistence is not
   fail-closed.
5. Prekey/group secrets are still JSON at rest without an
   encryption-at-rest layer.
6. `apps/awe-node/src/main.rs` remains ~18.6k lines; new routes must
   go into focused modules.
7. Three-node storage recovery, two-node messenger/wallet/co-sign
   tests, and NAT WAN traversal remain unexecuted/unproven.

## Next priorities

1. Inspect the executed Actions runs for `768bb9e` (core, cross-platform,
   security-audit) and record real results; fix whatever fails.
2. Fix prekey consumption ordering and fail-closed persistence
   (`core/src/messenger.rs`), then encrypt secret state at rest.
3. Add recipient ACK (correlation registered before send) and
   persistent replay protection for E2E message kinds.
4. Execute the multi-node test matrix on the current SHA.
5. Begin modular extraction of `apps/awe-node/src/main.rs`.

No branch or PR was created; no force-push or history rewrite occurred.
All work was committed directly on `main`.


## 2026-12-18 - Run 62: storage evidence and Phase 2 audit

### Main-only repository baseline

- Default branch: `main`; audited source head before this run's edits:
  `e7d6b5996fcdc3a6a73974f2d5c8a04d0e336446`.
- Final source/documentation head at the time of this entry:
  `124d6d5ea2ef0a61eea7169b6e3b359f631347ff`.
- The tree contains the restored `core.yml`, `cross-platform.yml`,
  `format.yml` and `security-audit.yml` workflows. There are 18 open
  draft PRs and zero open non-PR issues. Old PRs were read-only; no branch
  was checked out or used.
- No local Rust toolchain is installed in the execution environment. All
  compile/test claims below are tied to GitHub Actions run IDs.

### Source changes on main

- `11c440b`: first Clippy cleanup pass: typed wallet-import and repair
  contexts, compact placement/gossip aliases, `Result::inspect`, redundant
  binding removal, boxed transfer outcome and constant assertion.
- `09084d3`: rustfmt correction for the constant assertion.
- `8de196c`: boxed the transfer ACK variant, introduced
  `economy_api::ApiContext`, converted 14 economy API tests and updated the
  desktop storage result helper plus its tests.
- `29be321`: an intermediate formatter pass duplicated the test-call
  assignment prefix. CI rejected this syntax; it was not hidden or rewritten.
- `124d6d5`: corrected the formatting transformation. The format workflow
  passed on this SHA.

### Storage transaction evidence

The current source now includes:

- CSPRNG request IDs and a bounded pending tracker for storage operations.
- ACK validation bound to the expected authenticated sender, request ID,
  file ID, shard index and content hash.
- A one-use transfer-response path that validates the remote shard payload
  before correlating it to the pending download.
- Separate bounded pending ACK/transfer maps and operation-specific
  validation.
- Upload results that distinguish `sent_remote` from
  `confirmed_remote` and `unconfirmed_remote`; manifest persistence uses
  atomic storage helpers and does not silently count planned placements as
  confirmed.
- Desktop status text now reports peer-bound durable shard placements and
  unknown placements separately. Old backend responses lacking confirmation
  fields fail closed.

The test `three_node_remote_only_storage_recovery` launches three actual
`awe-node` child processes with separate data directories and loopback
ports. It confirms 24 remote placements, kills the source, deletes all of
its local shard objects, restarts it, retrieves remote shards and verifies
the exact reconstructed payload. This passed on source SHA `e7d6b599`
in [Workspace CI run 50291225963](https://github.com/ARARAT33/AWENET/actions/runs/50291225963).
Current-main rerun is tracked separately below. This is three-process
loopback evidence, not a multi-host WAN or independent-device test.

### Current-main CI at source SHA 124d6d5

- Rust format: passed — [run 50294251877](https://github.com/ARARAT33/AWENET/actions/runs/50294251877).
- Linux and Windows workspace builds: passed.
- Linux unit/integration suite: 839 passed, 0 failed.
- Windows unit/integration suite: 834 passed, 0 failed.
- Linux and Windows `product_smoke`: 9 passed on each platform, 0 failed.
  Both logs explicitly show `manifest_replication_ack_round_trip` and
  `three_node_remote_only_storage_recovery` passing.
- Linux and Windows Clippy with `-D warnings`: passed.
- Frontend syntax/UI contracts: 125 Node tests passed.
- Architecture integrity: passed.
- Security workflow: `cargo audit` passed; the workflow's locked test
  step was still running at the time of this update — [run 50294251798](https://github.com/ARARAT33/AWENET/actions/runs/50294251798).
- Cross-platform package workflow: Linux ARM64 and Linux x64 passed;
  Android, macOS Intel, macOS Apple Silicon and Windows x64 were still
  running — [run 50294251869](https://github.com/ARARAT33/AWENET/actions/runs/50294251869).

The source SHA is validated on Linux and Windows for format, build, unit /
integration tests, product smoke and Clippy. Security workflow completion
and five package targets remain outstanding; no release or device install
is implied by these results.

### Phase 2 audit findings

- Admin/user registry, identity and node lifecycle routes exist, with session
  and role checks on privileged routes.
- Data-centre/data-group/centre-group domain actions exist in
  `core/src/network_control.rs` and have core/product test coverage.
  The HTTP mutation entry point is Founder/session-authorized
  `POST /api/network/control`, but the desktop UI has no call to it and
  does not expose complete DC/DG/CG creation, membership and recovery flows.
- Site and topology read APIs exist; site publishing/ownership and remote
  fetch/recovery still need full independent-node acceptance.
- Tauri `lib.rs` calls `Command::spawn()` but discards the child handle;
  Android `AweNodeService.kt` declares JNI methods with no matching Rust
  JNI exports found in the repository; Windows/Linux service modules remain
  template-level; AWEOS remains an integration wrapper.
- NAT STUN now uses a route-selected UDP socket and has loopback-level
  coverage, but WAN NAT traversal/relay is not verified.
- Messenger still lacks sender-visible recipient application ACK completion,
  persistent replay protection, safe one-time-prekey consumption ordering,
  fail-closed secret persistence and encrypted-at-rest prekey/group state.

### Next priorities

1. Record the final outcomes for Workspace CI, product smoke, Clippy,
   security audit and all six platform builds on SHA `124d6d5`.
2. Build a real DC/DG/CG management vertical slice: versioned API contract,
   Founder/session authorization, signed mutation, persistence/recovery,
  desktop UI states and a two/three-node acceptance test.
3. Fix Messenger prekey consumption and persistence ordering, then add
   recipient ACK and persistent replay protection.
4. Retain and supervise the Tauri sidecar; implement Android JNI exports
   and device lifecycle tests.
5. Continue extracting `apps/awe-node/src/main.rs` into focused route and
   domain modules without changing API contracts.

No branch/PR workflow was used; all source and documentation commits were
made directly on `main`.
