# Foreign recipe fixtures

Inputs for `eb-stack package inspect` and `eb-stack package plan`
(conda-forge + Spack -> manifest, SBOM, Resolvo locks, and EasyBuild recipes).

| Path | Format | Notes |
|------|--------|--------|
| `conda_zlib/meta.yaml` | classic conda-build `meta.yaml` | plain YAML, single source |
| `conda_quill/meta.yaml` | classic conda-build `meta.yaml` | frozen from conda-forge quill-feedstock @878fb28; header-only, `test -d`/`test -f ${PREFIX}` checks with `[unix]`/`[win]` selectors |
| `conda_eon/recipe.yaml` | rattler-build v1 (`context` + multi-source) | frozen from conda-forge eon-feedstock |
| `conda_eon_buildsh/` | rattler-build v1 + `build.sh` | abridged from conda-forge eon-feedstock @9ed0d47 (eOn 3.7.1); `build.sh` runs `prepare_expanded_sources.py` and `rm -f subprojects/*.wrap` before `meson setup`; `eon-3.7.1/subprojects/` holds the wraps an unpacked tree would carry |
| `spack_zlib/package.py` | minimal Spack DSL | single base class |
| `spack_eon/package.py` | real Spack `Eon(MesonPackage)` | frozen from spack-packages |
| `spack_qmcpack/package.py` | real Spack `Qmcpack(CMakePackage, CudaPackage)` | multi-base + tag versions |
| `pypi_bs4/` | Warehouse JSON + robot | leftover `beautifulsoup4`; `soupsieve` via `Python-bundle-PyPI` |
| `pypi_numpy/` | Warehouse JSON + robot + sdist tree | `numpy` already provided; leftover depends on `SciPy-bundle`; `torch` refuses or uses `PyTorch`; `eon-akmc-resolvo.json` plus `eon-akmc-resolvo/` wraps so SAT takes `PyYAML` / `quill` / `cbindgen` / `Eigen` from the robot |
| `cran_jsonlite/` | DESCRIPTION / CRAN JSON + robot | leftover R package against an `R` leaf |
| `cargo_readcon/` | Cargo.toml + crates.io JSON + robot | PyO3 crate `readcon`; `Rust` / `maturin` / `binutils` leaves |

These drive parser regression; they do **not** claim parity with hand-authored
EasyBuild PR recipes (product flags, EB generation pins, multi-source extract
layout remain residual).
