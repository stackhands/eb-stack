Bounded fuzz targets cover easyconfig parsing, easystack entries, command-line specs, and domain, version and modulerc parsing.
Patch options, OSV, SBOM and manifest documents, Spack, wheel, PyPI, CRAN and Cargo metadata, and easyconfig emission have targets of their own.
The test suite replays a committed corpus, and `fuzz/bounded.sh` runs the cargo-fuzz targets.
Lean 4, Temporal Logic of Actions and Comparator checks cover the scratch gate, the replay, and the recorded-path, percent-escape, PEP 508, wide-digit, remote-patch, Spack-pin and patch-level fixes.
The same checks cover a digit run past `u64` in `numeric_components` and a series ceiling at `u64::MAX`.
They cover an open series below the successor of the nearest earlier component that has one.
They cover a toolchain-family split on a character boundary.
`guess_patch_level` counts a `.` component as one strip level, so a patch from `diff -ru ./pkg.orig ./pkg` keeps the `-p2` level that EasyBuild gives it.
