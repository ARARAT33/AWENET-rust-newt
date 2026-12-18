# Site Manifest resource bounds — 2026-12-11

Persisted Site Manifests are untrusted input even when their signatures are checked: a damaged or attacker-supplied file must not cause an unbounded allocation before verification.

The host now applies these limits at creation, signing, verification and persistence boundaries:

- Maximum serialized manifest file: 16 MiB.
- Maximum files per manifest: 4,096.
- Maximum UTF-8 path length: 1,024 bytes.
- Maximum content-type length: 256 bytes.
- Path and content-type metadata may not contain control characters.

`load_manifest_from_path` opens the final path component without following symlinks (`O_NOFOLLOW` on Unix and `FILE_FLAG_OPEN_REPARSE_POINT` on Windows), validates the opened handle as a regular file, and reads through a 16 MiB + 1 byte cap. This avoids a check-then-open symlink race. The extra byte detects a file that grows after the initial metadata check. Oversized files are rejected as invalid data.

Directory enumeration uses the same bounded loader. Therefore startup garbage collection cannot mistake an unreadable/oversized manifest for an empty reference set: collection stays pending and preserves every object until the invalid manifest is repaired or removed. The existing atomic manifest writer remains responsible for publication durability.

These bounds are intentionally conservative and are enforced consistently by `SiteManifest::sign`, `SiteManifest::verify`, `AweHost::publish_manifest`, `AweHost::save_manifest`, and the disk loader. Existing manifests within the limits retain their signature format; no dependency or wire-protocol change is introduced.

Regression tests cover:
- direct rejection of an oversized sparse manifest file;
- garbage-collection fail-closed behavior with a valid live object and an orphan object;
- rejection of excessive file counts and oversized path/content-type metadata.
