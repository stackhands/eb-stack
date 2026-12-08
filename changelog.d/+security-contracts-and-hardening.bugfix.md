Harden security contracts, streaming ingestion, OOM node evaluation, and SBOM/CLI edge cases:

- Upgrade `rfc9162` crates from `0.8.1` to `0.11.0` and update `curve25519-dalek` off `RUSTSEC-2026-0620`.
- Stream `ledger ingest-bot` tarballs (gzip via `MultiGzDecoder`, zstd via piped `zstd -d -c --`, and raw tar) without buffering full archives in RAM, reading only `.lua` modulefiles and `.eb` easyconfigs.
- Enforce archive filename sanitization, zip-slip member path rejection, and post-extract symlink escape checks in `patch_apply::unpack`.
- Validate `closure` ledger records (`closure.closure_id` and `closure.archive_sha256`), index both fields in tile sidecar keys, and make `.stale-*` directories unique per process/microsecond.
- Replace the multithreaded `libc::umask` toggle in `ledger_maintenance::atomic_write` with `/proc/self/status` `Umask:` reading and PID-scoped temporary files.
- Bound `UreqClient::get` with connect/read timeouts and a 256 MiB response cap.
- Evaluate `stack oom --easystack` against explicit `--node` partitions when `--node` is supplied.
- Add `--generation` to `stack provided` (defaulting to `foss-2026.1`), percent-encode PURL `bom-ref` components, guard multi-version name lookups in `sbom::mapped`, and record unresolved requirements as BOM metadata properties.
- Replace the remaining site-specific system example name in `buildenv.rs`, tighten `lychee.toml`, `ci_docs.yml`, `release.yml`, Shibuya CSS tokens, `export.el`, and Dependabot Cargo updates.
