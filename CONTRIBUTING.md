# Contributing to eb-stack

Thank you for your interest. eb-stack turns conda-forge, Spack, and EasyBuild
inputs into source-evidenced SBOMs, Resolvo locks, conventional EasyBuild
variants, and persisted build campaigns. Clear, tested, reproducible changes
win.

## Development environment

Rust 1.90 is the minimum supported toolchain; current stable is used for the
main test and lint gates. [pixi](https://pixi.prefix.dev/latest/getting_started/) provides docs and optional
dev tasks:

```bash
cargo test --locked --lib
cargo test --locked --test reproduce_real_prs --test bump_emit
prek run -a                   # or: pixi run -e dev prek
pixi run -e dev check         # fmt + clippy + lib tests
pixi run -e docs docbld       # orgmode to rst to Sphinx (Shibuya)
```

Build heavy work on a remote builder when local compiles thrash the machine.

## Run the formal checks

`pixi run -e dev formal` runs the Lean 4 proofs and the Temporal Logic of Actions models in `formal/`.
That task sets `EB_STACK_FORMAL=1` and runs `cargo test --locked --test formal_checks -- --nocapture`.
Install `elan` so that `lean` is on `PATH`.
`formal/lean-toolchain` pins `leanprover/lean4:v4.34.1`.
`elan` reads that pin from `formal/`.
The first Lean run needs the network to fetch that pin.
Install `java` for the Temporal Logic of Actions model checker.
`FORMAL_CHECKER_JAR` names `tla2tools.jar`.
From the top of the repository, pass that jar to the formal task:

```sh
FORMAL_CHECKER_JAR=/path/to/tla2tools.jar pixi run -e dev formal
```

## Code style and gates

- `prek run -a` (trailing whitespace, YAML/TOML, codespell, large files)
- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings` when you touch Rust
- All tests relevant to your change must pass
- New public CLI surface needs a flag in `docs/orgmode/reference/cli.org` and
  either a unit test or an integration test under `tests/`
- Known maintainer-bump regressions live in `tests/reproduce_real_prs.rs` and
  must stay green (library **and** CLI auto-bump)
- Every pull request adds a news fragment, `changelog.d/+<topic>.<type>.md`
  with type `feature`, `bugfix`, `doc`, `removal` or `misc`;
  `towncrier build --draft --version X.Y.Z` shows how it renders

## Documentation

Primary docs live in orgmode under `docs/orgmode/` (Diataxis). Edit there,
then build:

```bash
# once: isolated system-Python environment for the native Rust extension
python3 -m venv .venv-docs
export RUSTFLAGS='-C linker=cc'
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc
.venv-docs/bin/pip install 'sphinx>=9,<10' shibuya sphinx-sitemap \
  sphinx-copybutton sphinx-design 'sphinxcontrib-rust>=1,<2' \
  'sphinx-rustdoc-postprocess>=0.1,<0.2'
cargo install sphinx-rustdocgen   # or use an existing ~/.cargo/bin copy

export EB_STACK_DOCS_PYTHON=$PWD/.venv-docs/bin/python
pixi run -e docs docbld
scripts/check-doc-links.sh docs/build
pixi run -e docs linkcheck
# HTML to docs/build/index.html (includes crates/eb_stack/* Rust API)
```

The Sphinx task treats warnings as errors. The rendered-link check rejects
links to generated RST and incorrect source-edit targets; the Lychee task
checks the rendered site and README links.

`sphinxcontrib-rust` contains a native Rust extension. The explicit linker
environment keeps that extension on the host Rust/C linker rather than a
linker injected by the documentation package environment.

Do not hand-edit generated `docs/source/**/*.rst` or `docs/source/crates/`.

## Packaging campaigns

Follow `skills/annual-bump/SKILL.md` (generation rebuild) and
`skills/new-package/SKILL.md` (conda-forge/Spack: new EasyBuild recipe). Run
`skills/verify-recipe/SKILL.md` over what they emit before a build or a push,
and `skills/tool-repair/SKILL.md` when the emitted file needed a hand
correction: a manual fix that does not return as a regression test is a
defect this tool reproduces on the next run. Keep site hostnames, paths,
credentials, scheduler sizing, and private module names in the site target
layer. The public files contain reusable package intent and target topology.

## Releasing

The [release guide](https://github.com/stackhands/.github/blob/main/RELEASING.md) has the steps.
`main` takes changes from pull requests only, so a release gets a branch `chore/release-X.Y.Z`.
The hook in `cog.toml` also writes `llms.txt` and `llms-full.txt` again.

`CITATION.cff` gets no `date-released`.
`tests/public_metadata.rs` rejects that line, so the field stays absent until the test is updated for a published citation.

These workflows run on the tag:

- `release.yml` comes from cargo-dist and has edits by hand, which `dist-workspace.toml` lists.
  It builds the installers and archives, and drafts the release.
  The addresses of the installers work once the draft is published.
- `publish.yml` uploads `eb_stack` to crates.io with Trusted Publishing, and skips a version that crates.io has already.
  Then it registers the server with `mcp_registry.yml`.

The jobs `host`, `crates` and `publish` in them run in the environment `release`.

crates.io gives a token only after it lists stackhands/eb-stack as a Trusted Publisher.
Until then, upload the crate by hand from the tagged checkout, and start the registration from the tag:

```bash
cargo publish --locked
gh workflow run mcp_registry.yml --ref vX.Y.Z
```

Verify the binary surface:

```bash
cargo build --release
./target/release/eb-stack --version
# prints eb-stack 0.20.0
```
