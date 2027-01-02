# Fuzzing eb-stack

`src/fuzz_harness.rs` holds one target for each parser, decoder and encoder family.
Every target cuts its input to 64 KiB.
Every file a target opens is inside a scratch tree.
The scratch guard refuses a NUL byte, an absolute path, a climb that leaves the scratch root, and a symbolic link that leaves it.

## Replay in the test suite

`cargo test --locked --test it_stack_a -- fuzz_harness::` replays the committed corpus in `tests/fuzz_corpus/`, the empty input, and a fixed sequence of mutations.
`EB_STACK_FUZZ_LIMIT` sets the number of mutations per target.
An unset value, or a value outside 1 to 1000000, uses 256.

## Checks

The patch target checks that a level from the patch probe names a file inside the scratch root.
The OSV target refuses a percent escape that is not two hexadecimal digits, and a recorded file name that leaves the scratch directory.
The SBOM target checks that a package-URL qualifier writes `%` only as two hexadecimal digits.
The manifest, Spack, PyPI, CRAN and Cargo targets lower a parsed recipe and check that a remote patch name is one segment and that a Spack `==` pin stays exact.
A digit-free `*` is any version, the same cut `canonical_version_constraint` uses, so that pin stays unconstrained.
The PyPI target checks that a pin written after an extras list is kept when the requirement has no marker.
The emission target parses the easyconfig it writes.
The progress target builds a task graph and a run state and checks the `stack progress` report.
It checks one status per task, counts that sum to the total, blocked tasks behind failures, and readiness that matches `stack next`.
The seeds of the progress target are byte literals in `src/fuzz_harness.rs`.

## cargo-fuzz

The binaries in `fuzz/fuzz_targets/` call the same targets.
They need a nightly toolchain and `cargo-fuzz`.

```sh
cargo install cargo-fuzz
pixi run -e dev fuzz
```

`fuzz/bounded.sh` runs each target for `EB_STACK_FUZZ_LIMIT` runs, 1000 by default.
A value outside 1 to 1000000 makes the script exit 2.
It copies the committed corpus under `target/fuzz-corpus/` before libFuzzer starts.
