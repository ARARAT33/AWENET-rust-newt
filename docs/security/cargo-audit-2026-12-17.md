# cargo-audit run — 2026-12-17

Local evidence run on top of the curve25519-dalek 5.1.0 migration
(`ba46088`, RUSTSEC-2026-0620). No push/merge was performed by this run.

## Tool and commands

```sh
# user-local install, no sudo (built from source, ~18 min on this machine)
cargo install cargo-audit --root ~/workspace/cargo-tools --locked
# -> Installed package `cargo-audit v0.23.0`

cargo audit   # in the workspace root, against the committed Cargo.lock
```

Advisory database: 1654 advisories loaded from the RustSec advisory DB;
360 crate dependencies scanned.

## Result before fixes

Exit code 0, **0 vulnerabilities**, 9 allowed warnings:

| Crate | Version | Kind | Advisory |
|---|---|---|---|
| instant | 0.1.13 | unmaintained | RUSTSEC-2024-0384 |
| lru | 0.7.8 | unsound | RUSTSEC-2026-0253 |
| rustix | 1.1.5 | unsound | RUSTSEC-2026-0486 |
| tokio | 1.53.2 | unsound | RUSTSEC-2026-0386 |
| clipboard-win | 5.4.1 | yanked | — |
| pin-project-lite | 0.2.17 | yanked | — |
| serde | 1.0.229 | yanked | — |
| serde_core | 1.0.229 | yanked | — |
| serde_derive | 1.0.229 | yanked | — |

Note: curve25519-dalek 5.1.0 no longer appears — RUSTSEC-2026-0620 is
cleared by the earlier dalek migration.

## Fixes applied (lockfile only, semver-compatible)

```sh
cargo update -p tokio --precise 1.53.3   # minimal patched version, not latest 1.54.x
cargo update -p rustix@1.1.5 -p pin-project-lite \
             -p serde -p serde_core -p serde_derive -p clipboard-win
```

| Crate | From | To | Clears |
|---|---|---|---|
| tokio | 1.53.2 | 1.53.3 | RUSTSEC-2026-0386 (patched >=1.53.3) |
| rustix | 1.1.5 | 1.1.6 | RUSTSEC-2026-0486 (patched >=1.1.6) |
| pin-project-lite | 0.2.17 | 0.2.19 | yanked |
| serde / serde_core / serde_derive | 1.0.229 | 1.0.230 | yanked |
| clipboard-win | 5.4.1 | 5.5.0 | yanked |

Only `Cargo.lock` changed (7 package versions); no `Cargo.toml` or source
changes were needed.

## Result after fixes

Exit code 0, **0 vulnerabilities**, **2 allowed warnings** remain
(instant, lru — see below).

## Remaining warnings — not safely fixable in this slice

### lru 0.7.8 — RUSTSEC-2026-0253 (unsound)

Potential use-after-free due to lack of panic safety in
`LruCache::pop()`; patched in lru >= 0.18.2. `lru` is not a direct
dependency: it is pulled in by `reed-solomon-erasure 6.0.0`, which
constrains it to the 0.7 line (`cargo update -p lru --dry-run` locks
0 packages; `reed-solomon-erasure` itself has no newer compatible
release). Fixing this requires replacing or forking
`reed-solomon-erasure` (used by `awep2p-core` erasure coding) or an
upstream release — a dependency-replacement decision, not a lockfile
bump. Not done here.

### instant 0.1.13 — RUSTSEC-2024-0384 (unmaintained)

No fixed upgrade is available. Transitive via
`parking_lot 0.11.2` / `parking_lot_core 0.8.6`, also pulled in by
`reed-solomon-erasure 6.0.0` (`cargo update -p instant --dry-run`
locks 0 packages). Same blocker as `lru`: it disappears only when
`reed-solomon-erasure` is replaced/upgraded upstream.

Both remaining warnings therefore share one root cause and one future
action: evaluate a maintained `reed-solomon-erasure` successor (or
vendor/fork) in a dedicated slice with erasure-coding compatibility
tests, rather than forcing an incompatible transitive bump.

## Resolution (same day, WAVE-16)

That dedicated slice replaced `reed-solomon-erasure` with an in-tree
implementation (`core/src/erasure.rs`, no new dependencies) instead of
forking it:

- For total shard counts <= 256 the encoding is byte-for-byte
  identical to the removed crate's GF(2^8) coding (same field
  polynomial 0x11d, same Vandermonde construction), pinned by
  golden-vector tests captured from the old crate before removal, so
  previously stored shards remain readable.
- Totals in 257..=4096, which the old crate always rejected (this
  included the 450+550 `hyper_sovereign` policy), now encode via
  GF(2^16) with the same construction; no legacy shards can exist
  for those policies. Totals above 4096 fail closed before matrix
  allocation.
- Removed from `Cargo.lock`: `reed-solomon-erasure`, `lru`,
  `instant`, `parking_lot` 0.11.2 / `parking_lot_core` 0.8.6, `spin`,
  and their exclusive transitive deps (`ahash`, `hashbrown` 0.12,
  `redox_syscall` 0.2) — 360 -> 351 scanned dependencies.

`cargo audit` after the change: exit 0, **0 vulnerabilities,
0 warnings**.
