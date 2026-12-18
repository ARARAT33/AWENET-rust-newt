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
