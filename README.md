<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/eb-stack-logo-dark.svg">
    <img src="assets/branding/eb-stack-logo.svg" alt="eb-stack" width="420">
  </picture>
</p>

**Turn foreign and EasyBuild recipes into resolved, build-evaluated package bundles.**

`eb-stack` parses conda-forge, Spack, PyPI, Comprehensive R Archive Network (CRAN), Cargo, LuaRocks, Raku, and EasyBuild recipes into one canonical package plan. It emits a planned CycloneDX Software Bill of Materials (SBOM), solves each product profile with Resolvo, writes one conventional `.eb` file per installable variant, and drives the recipes through a persisted remote build campaign.

A plan is not a build. `package plan` and `package bump` can establish only **resolves**. `campaign run` establishes **builds** and **binary-verified**.

The GitHub release and the crates.io package are 0.21.0 and carry every command here except those the changelog lists as unreleased.

## When EasyBuild alone is enough

For one recipe, or one build list on one machine, EasyBuild has the tools: `eb --try-software-version` and `--try-update-deps` for a bump, `--inject-checksums` for its checksums, `--robot` with `--dry-run` or `--missing-modules` for what a list would build, and `--easystack` or `--from-pr` for the list itself. EESSI builds its stack that way, through easystack files and its bot.

eb-stack is for what those leave to a site:
- recipes from conda-forge, Spack, PyPI, CRAN, Cargo, LuaRocks and Raku turned into easyconfigs, with a CycloneDX SBOM and a Resolvo lock per variant;
- a whole stack solved under a version policy against the stack it replaces (`stack solve`), and a build list split into shards with disjoint dependency closures that build in parallel (`stack shard`);
- builds admitted under a scratch inode quota (`stack admit`), which [eb-pipeline](https://github.com/stackhands/eb-pipeline) calls before each shard;
- which loaded modules exist for another CPU target (`stack arch`), which [eessi-arch-guard](https://github.com/stackhands/eessi-arch-guard) asks before a job is queued, and which used software the next stack lacks (`stack gap --site`), from [eb-keep-logs](https://github.com/stackhands/eb-keep-logs) `usage --active`;
- an append-only ledger of what was built and published (`ledger`), which [eb-staged-rebuild](https://github.com/stackhands/eb-staged-rebuild) appends to.

The [glossary](docs/orgmode/reference/glossary.org) defines closure, generation, baseline, and reachability. Read [Why eb-stack over stock EasyBuild and EESSI-bot](https://eb-stack.rgoswami.me/explanation/vs-stock-easybuild.html) for the side-by-side comparison, or start with the [tutorial](docs/orgmode/tutorial.org).

[![CI](https://github.com/stackhands/eb-stack/actions/workflows/ci_test.yml/badge.svg)](https://github.com/stackhands/eb-stack/actions/workflows/ci_test.yml)
[![Docs](https://github.com/stackhands/eb-stack/actions/workflows/ci_docs.yml/badge.svg)](https://github.com/stackhands/eb-stack/actions/workflows/ci_docs.yml)
[![crates.io](https://img.shields.io/crates/v/eb_stack.svg)](https://crates.io/crates/eb_stack)
[![docs](https://img.shields.io/badge/docs-eb--stack.rgoswami.me-blue)](https://eb-stack.rgoswami.me)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Discovery

- [llms.txt](llms.txt) indexes the manual. [llms-full.txt](llms-full.txt) repeats every page in one file.
- [Contributing](CONTRIBUTING.md) describes contribution and validation requirements.
- The skills for inspect, plan, bump, a stack SBOM, pull-request overlap, and the stdio server are under [skills/](skills/).
- The Model Context Protocol manifest is [server.json](server.json). Client configuration is the manual page [Model Context Protocol server](https://eb-stack.rgoswami.me/reference/mcp.html).

## Pipeline

<p align="center">
  <img src="assets/illustrations/04-pipeline.png" alt="eb-stack data flow from foreign recipes through Resolvo locks to campaigns" width="900">
</p>

```text
conda-forge / Spack / EasyBuild
              │
              ▼
 canonical package.plan.json ─── package.sbom.cdx.json
              │
              ▼
 profile materialization + stack policy + Resolvo
              │
              ├── locks/<profile>.lock.json
              └── easyconfigs/<letter>/<name>/<variant>.eb
                              │
                              ▼
             target-routed campaign + typed findings
```

New packages and bumps use the same artifacts. A bump is an EasyBuild-origin plan plus SBOM and Resolvo lock, not a standalone text rewrite.

## Claim ladder

<p align="center">
  <img src="assets/illustrations/02-claim-ladder.png" alt="Claim ladder: inspect has no claim; plan/bump establish resolves; campaign establishes builds and binary-verified" width="420">
</p>

Report these claims independently:

1. **resolves**: every requested profile has a Resolvo lock and emitted recipe;
2. **builds**: every emitted recipe completes through EasyBuild on the configured target;
3. **binary-verified**: every declared profile verification command succeeds.

`package inspect` establishes none of them. `package plan` and `package bump` can establish only `resolves`. `campaign run` establishes the other two.

## Install

The crate is `eb_stack` on crates.io; the installed binary is `eb-stack`.
Rust 1.90 or newer is required when building from source. `rustc` 1.83
stops while reading the crate index: the Cargo feature `edition2024` is
not stabilized. `rustup toolchain install stable` and `rustup default
stable` provide a new enough compiler.

The GitHub release is 0.21.0, with installers and archives for Linux
(x86-64, aarch64), macOS and Windows, and `eb-stack --version` prints
`0.21.0` for it, as a build of this tree does. `cargo install eb_stack
--locked` builds the same 0.21.0 from crates.io.

`cargo binstall` is not part of a Rust install. `cargo binstall
eb_stack` fails with `no such command: binstall` until that program is
installed on its own; it then installs the release binary.

From this checkout:

```sh
git clone https://github.com/stackhands/eb-stack.git
cd eb-stack
cargo build --locked --release
install -Dm755 target/release/eb-stack ~/.local/bin/eb-stack
```

Add `~/.local/bin` to `PATH`. `eb-stack --version` then prints
`eb-stack 0.21.0`. The test suite is `cargo test --locked`, in
[Tests](#tests). It is not required before the first solve.

The ledger commands `ledger backfill`, `ledger anchor`, `ledger verify-anchors` and `ledger project` need a Unix system; on any other they exit with an error.

Build the Rust binary on a suitable compilation machine. EasyBuild installs belong on the target selected by the public target configuration, not necessarily on the machine running the CLI.

Documentation: [https://eb-stack.rgoswami.me](https://eb-stack.rgoswami.me)

## Inspect from a fresh clone

The repository includes foreign-recipe and package-config fixtures, so the parsing
boundary can be exercised without an EasyBuild installation or external robot
tree:

```sh
eb-stack package inspect \
  --source fixtures/foreign_ingest/conda_eon/recipe.yaml \
  --format conda-forge \
  --toolchain foss/2026.1 \
  --package-config examples/packages/common.toml \
  --package-config examples/packages/eon.toml \
  --out-dir /tmp/eon-inspect

python3 -m json.tool /tmp/eon-inspect/package.plan.json >/dev/null
python3 -m json.tool /tmp/eon-inspect/package.sbom.cdx.json >/dev/null
```

This writes the canonical build manifest and planned CycloneDX SBOM. It does
not solve dependencies, emit recipes, or make a build claim; those stages need
an EasyBuild robot tree and a configured build target.

## Documentation

The manual is organized around operator tasks:

- [get started](docs/orgmode/get-started.org) on the bundled fixtures;
- [installation](docs/orgmode/install.org) for Linux, macOS, Windows, crates.io, and a checkout;
- [sharding and inode admission](docs/orgmode/explanation/sharding-admission.org);
- [foreign recipe to verified package](docs/orgmode/tutorial.org);
- [package bundle schemas](docs/orgmode/reference/package-bundles.org);
- [layered build targets](docs/orgmode/reference/targets.org);
- [campaign state and typed findings](docs/orgmode/reference/campaigns.org);
- [repair a failed campaign](docs/orgmode/howto/repair-campaign.org);
- [command-line reference](docs/orgmode/reference/cli.org);
- [which modules carry a component](docs/orgmode/howto/component-reach.org),
  by name and version, by package URL, or by a Common Vulnerabilities and Exposures (CVE) id resolved through Open Source Vulnerabilities (OSV);
- [what a dependency closure answers](docs/orgmode/explanation/sbom-blast-radius.org).

The source manual lives in `docs/orgmode/`; the documentation workflow exports RST into `docs/source/` and validates the Sphinx site.

## Bump an existing recipe

```sh
eb-stack package bump \
  --source tests/repro_fixtures/gromacs/GROMACS-2024.4-foss-2023b.eb \
  --toolchain foss/2024a \
  --easyconfigs tests/repro_fixtures/universe_foss_2024a \
  --out-dir /tmp/gromacs-2024a
```

The output recipe is `/tmp/gromacs-2024a/easyconfigs/g/GROMACS/GROMACS-2024.4-foss-2024a.eb`; the same directory contains its manifest, SBOM, and `default` profile lock. Repeat `--easyconfigs` for overlays and use `--stack-policy` for European Environment for Scientific Software Installations (EESSI) or site preferences. `preferred` pins may fall back inside Resolvo; `locked` pins may not.

Known maintainer fixtures cover GROMACS, ScaFaCoS, MDTraj, Fiona, PuLP, and numba across `foss-2023b` to `foss-2024a`.

## Plan a new package

Package policy is public, layered TOML. Parsers preserve foreign names and
syntax without package-name branches; Resolvo matches case/punctuation-equivalent
robot names mechanically. Explicit ecosystem aliases, EasyBuild metadata,
build policy, and independently installable profiles live in package config.
Each profile emits one `.eb` file; Message Passing Interface (MPI) and OpenMP toolchain options alone do not
require a suffix.

Profiles can declare `platform` and `architecture` target context. Foreign
selectors are evaluated against those values before dependency solving, so a
target-specific dependency becomes a real Resolvo requirement instead of
disappearing with no message when planning runs on another host.

The Spack adapter parses Python into an abstract syntax tree (AST) without importing the recipe. It
statically evaluates literal data, bounded loops, formatting, and `when`
scopes; unsupported runtime expressions become source-located residuals rather
than guessed dependencies.

Parser notes are informational. Planning consumes only typed residual records,
so a note about successfully materializing dynamic source logic cannot
accidentally enqueue lead work. Genuine residuals carry a category, severity,
summary, and optional evidence and source provenance.

Conda revision numbers and compiler/stdlib/cross-build template requirements
are toolchain diagnostics rather than package-authoring work. Unknown templates
inside ordinary package identities remain explicit residuals.

Aliases use `foreign = "EasyBuild"` when both names share a version domain.
Component-to-provider mappings use
`foreign = { provider = "EasyBuild", constraint = "drop" }`, so a component
release such as a Python package version is never imposed on its containing
EasyBuild provider.

Package policy also has two generic EasyBuild inputs:

```toml
[build.easyconfig_parameters]
general_packages = ["ASPHERE", "KSPACE", "MOLECULE"]

[[build.patches]]
filename = "Orbit-2.0-portability.patch"
sha256 = "4f43b42fdcf84d0cf634d993dd944f252c8243dc612a919fe2825d56f937c8eb"
source = "patches/Orbit-2.0-portability.patch"

[[dependencies.requirements]]
name = "VTK"
roles = ["run"]
```

By default, a layer that declares `build.patches` replaces the preceding patch
list. Set `patches_mode = "merge"` in `[build]` to preserve patches extracted
from conda-forge or Spack while adding EasyBuild policy patches. A merged entry
with the same filename replaces that artifact, so a reviewed checksum and
source path can refine foreign metadata without creating a duplicate.

Easyconfig parameters are typed data, not Python fragments. Requirements
enter the canonical manifest and CycloneDX SBOM before Resolvo selects a
version. Package planning requires every source and patch SHA-256; emitted
checksums remain positional with sources first and patches second. Local patch
assets are verified and copied beside every emitted recipe. Checksum-addressed
remote patches retain their exact URL in `patches`; EasyBuild downloads and
verifies them during the build.

`scripts/fetch-upstream-trees.sh` creates a checkout of the pinned easybuilders trees.
Source the `env.sh` it writes so `$EB_EASYCONFIGS` is the develop
`easybuild/easyconfigs` directory.

```sh
eb-stack package plan \
  --source fixtures/foreign_ingest/conda_eon/recipe.yaml \
  --format conda-forge \
  --toolchain foss/2026.1 \
  --package-config examples/packages/common.toml \
  --package-config examples/packages/eon.toml \
  --package-catalog examples/package-catalog/eon.toml \
  --package-sources examples/package-sources/eon-companions.toml \
  --easyconfigs "$EB_EASYCONFIGS" \
  --easyconfigs fixtures/eon_foss_2026_1/easyconfigs \
  --stack-policy examples/stacks/eon-foss-2026.1.toml \
  --out-dir /tmp/eon
```

Against easybuild-easyconfigs develop `981d2123dd` that prints:

```text
closure_plan=/tmp/eon/closure.plan.json
closure_sbom=/tmp/eon/closure.sbom.cdx.json
build_order=/tmp/eon/build-order.json
manifest=/tmp/eon/package.plan.json
sbom=/tmp/eon/package.sbom.cdx.json
lock=/tmp/eon/locks/default.lock.json
easyconfig=/tmp/eon/easyconfigs/e/eOn/eOn-2.16.0-foss-2026.1.eb
patch=/tmp/eon/easyconfigs/e/eOn/eOn-2.16.0_safemath-eigen5-core-guard.patch
companion_manifest=/tmp/eon/packages/readcon-core-0.13.1-GCCcore-15.2.0/package.plan.json
companion_sbom=/tmp/eon/packages/readcon-core-0.13.1-GCCcore-15.2.0/package.sbom.cdx.json
companion_lock=/tmp/eon/packages/readcon-core-0.13.1-GCCcore-15.2.0/locks/default.lock.json
easyconfig=/tmp/eon/easyconfigs/r/readcon-core/readcon-core-0.13.1-GCCcore-15.2.0.eb
companion_manifest=/tmp/eon/packages/rgpot-2.5.3-GCCcore-15.2.0/package.plan.json
companion_sbom=/tmp/eon/packages/rgpot-2.5.3-GCCcore-15.2.0/package.sbom.cdx.json
companion_lock=/tmp/eon/packages/rgpot-2.5.3-GCCcore-15.2.0/locks/default.lock.json
easyconfig=/tmp/eon/easyconfigs/r/rgpot/rgpot-2.5.3-GCCcore-15.2.0.eb
```

Because `--easyconfigs` is also a discovery root, that plan writes
`closure.plan.json`, `closure.sbom.cdx.json`, and `build-order.json` next to
the manifest, even when no companion recipe was required.

The included eOn package policy is **core + `with_rgpot`**: Fortran/CuH2
client, readcon-core, and in-process RGPOT (engines dlopen at runtime). Fat
metatomic/xTB/serve are off by default; conda host deps for those names are
excluded from the solve. The stack policy only prefers Eigen 5 for the
safemath patch path. Historical full-product fixtures under
`fixtures/eon_packaging` and `fixtures/eon_foss_2026_1` remain as regression
snapshots of the old feedstock-parity surface.

Use `--format spack`, `examples/packages/common.toml`, and
`examples/packages/qmcpack.toml` for QMCPACK's
`package.py`. Its Spack version is pinned by commit rather than archive hash,
so planning also needs
`--source-checksum 511d5f368db002f2f77504619e1ada8d4a3034200d25feef6773d12a6ed6d18e`.
Parser output retains source spans, conda selectors, Spack
conditions/conflicts, dependency roles, and residual dynamic logic.

Inspect without solving or emitting recipes:

```sh
eb-stack package inspect \
  --source fixtures/foreign_ingest/spack_qmcpack/package.py \
  --format spack \
  --toolchain foss/2026.1 \
  --package-config examples/packages/common.toml \
  --package-config examples/packages/qmcpack.toml \
  --out-dir /tmp/qmcpack-inspect
```

## Check recipes

```sh
eb-stack recipe format /tmp/eon/easyconfigs/e/eOn/*.eb
eb-stack recipe lint /tmp/eon/easyconfigs/e/eOn/*.eb
eb-stack recipe check \
  --recipe /tmp/eon/easyconfigs/e/eOn/eOn-2.16.0-foss-2026.1.eb \
  --easyconfigs /path/to/robot \
  --easyconfigs /tmp/eon/easyconfigs
```

Before opening an easyconfig pull request, see it as the maintainer will. `eb --review-pr` prints no patch: it diffs each new easyconfig against the closest related easyconfigs already in the repository. `recipe review` selects the same files by the framework's rules and prints the diff against the closest one, with every differing line classed as expected (version, checksums, dependency versions), structural, or gratuitous (parameter order, quoting, reworded text, comments). `--strict` fails while a gratuitous difference remains:

```sh
eb-stack recipe review /tmp/eon/easyconfigs/e/eOn/eOn-2.16.0-foss-2026.1.eb \
  --easyconfigs-repo ~/src/easybuild-easyconfigs --strict
```

Checksums are positional: sources first, then patches. Missing dependency output includes compatible hierarchy members and candidates found in other generations. Fix the recipe or companion; do not bypass the check.

## Configure and run builds

Targets are layered as transport to executor to runtime to EasyBuild workload:

```sh
eb-stack target list --config examples/targets/base.toml --config ~/.config/eb-stack/site.toml
eb-stack target doctor \
  --config examples/targets/base.toml \
  --config ~/.config/eb-stack/site.toml \
  --target site-builder

eb-stack campaign run \
  --bundle /tmp/eon \
  --config examples/targets/base.toml \
  --config ~/.config/eb-stack/site.toml \
  --target site-builder \
  --state /tmp/eon.campaign.json
```

`campaign run` is a foreground command. Keep it under the site's normal
terminal or service supervisor and inspect the state from another shell with
`campaign status`. Only one run, claim, or resolution can write a state file at
a time. The process lock releases automatically if the controlling process
exits; before rerunning an interrupted state, confirm that its routed
container, scheduler job, or host command is no longer active.

Transport may be local or SSH; execution may be direct or Slurm; runtime may be host, Podman, or Docker. Site hostnames, paths, modules, and scheduler sizing belong in the site layer. Container targets must use ABI-specific install, work, and temporary roots; only source archives should be shared across runtimes.

Cargo searches ancestor directories for `.cargo/config.toml`. If target storage lives below a bind-mounted home directory, mount the campaign subtree again at a neutral container path such as `/eb-stack-campaigns`, then use that path for runtime `workdir` and EasyBuild `work_root`. The [target reference](docs/orgmode/reference/targets.org) includes the complete TOML pattern.

The runnable local target defaults to two parallel EasyBuild jobs so memory-heavy C++ compilations remain usable on common workstations. Treat `EASYBUILD_PARALLEL`, scheduler CPUs, and scheduler memory as one allocation: raise parallelism only when the target has measured headroom. A compiler process killed by the kernel or exhausted virtual memory is a retryable `resource` finding, not evidence that the selected dependency is incompatible.

For a local public example, build `skills/new-package/container/rocky9/Containerfile`, populate `/tmp/eb-stack/robot`, and use `examples/targets/local-podman.toml`. Keep bundles below `/tmp/eb-stack/bundles` so host and container paths match.

The lead and the workers are campaign roles, not required orchestration software.
The lead is the single owner that reads typed findings, applies repairs, and
retries through the requested claim rung. Workers are optional concurrent
participants that coordinate exclusively through finding ownership.

Campaign failures persist as typed findings. Workers coordinate repairs through owned queue operations:

```sh
eb-stack campaign finding claim --state /tmp/eon.campaign.json \
  --id attempt:1:finding:1 --owner worker-1

eb-stack campaign finding resolve --state /tmp/eon.campaign.json \
  --id attempt:1:finding:1 --owner worker-1 \
  --action "corrected package configuration" \
  --evidence "recipe check exits successfully" \
  --change examples/packages/eon.toml
```

The state file retains attempts, the active recipe, typed failure commands and
compact logs, ownership, repair evidence, and the claim ladder. A successful
retry supersedes the matching open finding.

## Solve a whole stack

```sh
eb-stack stack solve \
  --easyconfigs fixtures/gromacs_2025_to_next/easyconfigs \
  --stack-policy fixtures/gromacs_2025_to_next/policies/prefer_newer.json \
  --baseline-easyconfigs fixtures/gromacs_2025_to_next/easyconfigs \
  --lock-out stack.lock.json \
  --sbom-out stack.cdx.json \
  --build-list-out build.list \
  --stack-diff-out stack.diff.md
```

## See which easyconfigs an easyblock change reaches

```sh
eb-stack easyblock-reach \
  --easyblocks ~/src/easybuild-easyblocks \
  --easyconfigs ~/src/easybuild-easyconfigs \
  --file ~/src/easybuild-easyblocks/easybuild/easyblocks/generic/cmakemake.py \
  --reverse \
  --out-dir /tmp/cmakemake-reach
```

A change to `CMakeMake` reaches recipes that name it, recipes whose
`EB_<Name>` class subclasses it (GROMACS does), and extensions or bundle
components that resolve to it. `--range A..B` and `--pr N` read the
changed Python from a local clone (`refs/pull/N/head` for a pull request).
`--reverse` adds modules that depend on a reached module. The report is
`reach.toml`, `reach.json`, and `reach.md`.

## MCP

- MCP Registry name: `mcp-name: io.github.stackhands/eb-stack`

`eb-stack mcp` exposes the version-one workflows as Model Context Protocol (MCP) tools over stdio, and one tool
for `pr-overlap`, `rebuild-set`, `component-reach`, and `easyblock-reach`.
`eb-stack mcp --workspace ROOT` (or `EB_STACK_WORKSPACE`) is the root for the
recipe file tools and the one directory a tool call writes in.
`--read-root DIR` (or `EB_STACK_MCP_READ_ROOTS`) names a directory a tool
call may also read; without one it reads only inside the workspace.
`--config FILE` (or `EB_STACK_MCP_TARGET_CONFIGS`) names the target
configuration the target and campaign tools read; a tool call cannot name
another one.

- `eb_package_inspect`, `eb_package_plan`, `eb_package_bump`,
  `eb_package_latest`;
- `eb_recipe_read`, `eb_recipe_list`, `eb_recipe_edit`, `eb_recipe_write`,
  `eb_recipe_grep`, `eb_recipe_apply_suggestion`, `eb_recipe_diff`,
  `eb_dep_versions`;
- `eb_recipe_easyblock`, `eb_recipe_templates`, `eb_recipe_hierarchy`;
- `eb_recipe_check`, `eb_recipe_lint`, `eb_recipe_review`, `eb_recipe_format`;
- `eb_module_lint`, `eb_easyblock_dry_run`, `eb_build_log`, `eb_build_test`
  (easyblocks; `eb_easyblock_dry_run` and `eb_build_test` only with
  `EB_STACK_ALLOW_BUILD=1`);
- `eb_stack_solve`, `eb_stack_sbom`, `eb_stack_order`,
  `eb_stack_easystack`, `eb_stack_gap`, `eb_stack_provided`,
  `eb_stack_buildenv`,
  `eb_stack_shadow`, `eb_stack_batch`, `eb_stack_shard`,
  `eb_stack_capacity`, `eb_stack_footprints`, `eb_stack_schedule`,
  `eb_stack_next`, `eb_stack_fill`, `eb_stack_progress`, `eb_stack_admit`,
  `eb_stack_arch`, `eb_stack_files`, `eb_stack_generation`,
  `eb_stack_cuda_cc`, `eb_stack_known_failures`, `eb_stack_oom`,
  `eb_stack_bot_classify`, `eb_stack_sections`, `eb_stack_from_commit`,
  `eb_stack_inventory`;
- `eb_where` (query signed shard inventories across node types from any login node);
- `eb_component_reach` (same query as `component-reach`, including a purl or a CVE id);
- `eb_target_list`, `eb_target_doctor`;
- `eb_campaign_run`, `eb_campaign_status`;
- `eb_campaign_finding_claim`, `eb_campaign_finding_resolve`;
- `eb_pr_overlap` (`kind` `software-layer` or `easyconfigs`),
  `eb_rebuild_set`, `eb_easyblock_reach`;
- `eb_repro_summary`;
- `eb_ledger_append`, `eb_ledger_head`, `eb_ledger_tiles`, `eb_ledger_find`,
  `eb_ledger_sign_evidence` (opt-in, disposable workspace key only),
  `eb_ledger_verify_evidence`,
  `eb_ledger_show`, `eb_ledger_verify`, `eb_ledger_prove`, `eb_ledger_backfill`,
  `eb_ledger_anchor`, `eb_ledger_verify_anchors`, `eb_ledger_project`,
  `eb_ledger_ingest_bot`, `eb_ledger_ingest_closure`, `eb_ledger_move`.

`eb_recipe_edit` replaces an exact string and does not write a repeated match
unless `replace_all` is set. `eb_recipe_check` requires at least one
`easyconfigs` path (a `.eb` there means its easyconfigs directory) and
refuses a recipe that is not valid Python. `eb_recipe_lint` reports the
easyconfigs CI lint (F541, W605, W291), the check-contrib pycodestyle codes,
the easyconfigs test-suite checks and the review conventions (`EB_*`), plus
E999 for syntax errors, with a `clean` flag; the local rules cover the
check-contrib pycodestyle codes themselves, and it also runs
`eb --check-contrib` and merges the findings when `eb` is installed. `EB_STACK_EB`
names the `eb` to run, and `EB_STACK_EB=none` skips that check with the
report saying why, which keeps a lint deterministic on a host whose `eb`
would judge a recipe the local checks accept. An empty `EB_STACK_EB` counts as
unset. `eb_recipe_grep`
searches the workspace.

## Skills

Two produce recipes, three check them, three carry them somewhere, one repairs the generator.

Produce:

- [New package](skills/new-package/SKILL.md): conda-forge/Spack to profiles to bundle to lead/worker campaign.
- [Annual bump](skills/annual-bump/SKILL.md): EasyBuild recipe to SBOM + Resolvo bump bundle to campaign.

Check, before anything is built or pushed:

- [Verify recipe](skills/verify-recipe/SKILL.md): verify the checksum, the patches, the extension versions, the configure options and the dependency bounds against the real source, without spending a build.
- [EasyBuild dos and don'ts](skills/easybuild-dos-donts/SKILL.md): recipe-shape rules and the pre-PR checklist behind `recipe check`.
- [Easyblock fix](skills/easyblock-fix/SKILL.md): change an easyblock from an issue report, then verify it with the generated commands (`eb -x`) and a build that runs the test step.

Carry:

- [Upstream PR](skills/upstream-pr/SKILL.md): recipe set to maintainer-acceptable easybuild-easyconfigs PR, distilled from real merged and rejected PRs.
- [Site consume](skills/site-consume/SKILL.md): build an upstream recipe at a site through `--from-pr` / `--from-commit` instead of forking it into the site's repository.
- [EESSI extend](skills/eessi-extend/SKILL.md): test inside the EESSI compatibility layer and contribute to the software-layer easystacks.

Repair:

- [Tool repair](skills/tool-repair/SKILL.md): a hand correction to emitted output is a bug report; fix eb-stack, regression-test it on the remote builder, regenerate, and diff byte-for-byte.

The public issue and PR surface belongs to the human operator. The skills produce recipe sets and evidence; they do not open or mutate upstream issues or PRs.

## Tests

```sh
cargo test --locked --all-targets
```

The suite covers foreign syntax adapters, conditions, CycloneDX generation, profile materialization, stack-policy fallback, hierarchy-aware Resolvo locks, variant emission, known bump reproduction, target routing, persisted campaigns, binary verification, finding ownership, CLI, and MCP.

`pixi run -e dev formal` runs the Lean 4, Temporal Logic of Actions and Comparator checks.
That task sets `EB_STACK_FORMAL=1` and runs `cargo test --locked --test formal_checks --test comparator -- --nocapture`.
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

## License

[MIT](LICENSE) | [Code of Conduct](CODE_OF_CONDUCT.md) | [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md)

## Ledger event retries

A producer can retain one JSON event packet with a unique `build.event_id`
and retry `ledger append` with that same packet. An identical retry
acknowledges the recorded entry and signs the current head without adding
another line. Different content under the same identifier is refused.
The identifier belongs to one event, including its operation stage.

A failed signed-head write can occur after the record is durable. Retaining
the packet makes that failure recoverable without duplicating the event.
An acknowledged retry accepts `--expect-head` only when it matches a prefix
of the current history. A new append still requires the exact current head.
Head signature trust is checked through `ledger verify`; the expected-head
argument is an optimistic history check.

## Lesson

The [stackhands lesson](https://supersurf.rgoswami.me/stackhands/) runs `eb-stack` on a production cluster. Each step shows the command, the output it printed, and the EasyBuild, EESSI and Slurm commands that do the same job by hand. Its [reference page](https://supersurf.rgoswami.me/stackhands/reference.html) maps every command to an episode.

- [Planning and pipelining a stack](https://supersurf.rgoswami.me/stackhands/04-planning-and-pipelining-a-stack.html)
- [From scratch: adding eOn and a variant to an EESSI stack](https://supersurf.rgoswami.me/stackhands/07-from-scratch-eon.html)
- [Fix a base module locally, then give it back](https://supersurf.rgoswami.me/stackhands/11-fix-a-base-module-and-give-it-back.html)

<!-- stackhands:begin -->
## Part of stackhands

eb-stack is one of the [stackhands](https://github.com/stackhands) tools for building, installing and maintaining an HPC software stack with EasyBuild on top of EESSI. See [supersurf.rgoswami.me](https://supersurf.rgoswami.me/) for the full stack walkthrough and comparison with stock EasyBuild, EESSI and Slurm.

| Tool | Job | Docs |
|---|---|---|
| **eb-stack** | Turn conda-forge, Spack, PyPI, CRAN and Cargo recipes into easyconfigs; solve, shard and plan an EasyBuild build list | [docs](https://eb-stack.rgoswami.me/) |
| [eb-staged-rebuild](https://github.com/stackhands/eb-staged-rebuild) | Rebuild an installation beside the live one and swap it in, for a stack outside CernVM-FS that jobs read during the rebuild | [docs](https://stackhands.github.io/eb-staged-rebuild/) |
| [eessi-arch-guard](https://github.com/stackhands/eessi-arch-guard) | Reload EESSI and apply hardware-keyed [[env]] rules in a Slurm task that inherited a stack loaded for another CPU or GPU, as srun from a login shell does | [docs](https://stackhands.github.io/eessi-arch-guard/) |
| [eb-local](https://github.com/stackhands/eb-local) | Build on EESSI-extend inside a Slurm job's node-local disk, compile with RPATH, list/uninstall per CPU target, and export/promote/import signed relocatable module closures | [docs](https://stackhands.github.io/eb-local/) |
| [eb-keep-logs](https://github.com/stackhands/eb-keep-logs) | Keep a failed EasyBuild command's own output, which --tmp-logdir does not; rotate a pipeline's log tree | [docs](https://stackhands.github.io/eb-keep-logs/) |
| [eb-pipeline](https://github.com/stackhands/eb-pipeline) | Drive a site's EasyBuild builds and signed closure publication from one site file, through eb-stack, eb-local, eb-staged-rebuild and eb-keep-logs | [docs](https://stackhands.github.io/eb-pipeline/) |
| [rfc9162](https://github.com/stackhands/rfc9162) | Append-only Merkle logs hashed as RFC 9162, with tiled storage and signed checkpoints | [docs](https://stackhands.github.io/rfc9162/) |
| [zig-common](https://github.com/stackhands/zig-common) | The shared Zig library under the Zig tools: system calls, checked files, ELF/relocation/swap primitives, and child processes | [docs](https://stackhands.github.io/zig-common/) |
| [easybuild-workflow-template](https://github.com/stackhands/easybuild-workflow-template) | Content-addressed Snakemake workflow template for reproducible EasyBuild user prefixes and closure exports on EESSI | [docs](https://stackhands.github.io/easybuild-workflow-template/) |
<!-- stackhands:end -->
