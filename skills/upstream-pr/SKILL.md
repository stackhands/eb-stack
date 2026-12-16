---
name: eb-stack-upstream-pr
description: Shape eb-stack output into an easybuild-easyconfigs PR that maintainers accept. Use when drafting, reviewing, or repairing an upstream EasyBuild contribution, when a PR gets maintainer pushback, before handing recipes to the human-owned PR surface, or when producing a test report. Distilled from rejected eOn #26435, accepted-shape rework #26480, and QMCPACK #26437 SUCCESS.
---

# Upstream easybuild-easyconfigs PRs

Every rule here traces to a real maintainer decision or a campaign failure
that burned hours. The rejected eOn PR (#26435) and its accepted-shape rework
(#26480) are the canonical packaging pair. QMCPACK (#26437) is the canonical
test-report pair: FAILED reports from inventing workarounds, then SUCCESS
from the official EasyBuild CLI.

## EasyBuild CLI is mandatory (non-negotiable)

For upstream easyconfigs work, the **EasyBuild `eb` command** is the interface
to the project. Do not invent parallel paths.

| Task | Required command | Forbidden substitutes |
|------|------------------|----------------------|
| Style + checksum gate | `eb --check-contrib path/to/*.eb` | hand-waving style, treating eb-stack lint as the host contribution check |
| Prove GitHub integration | `eb --check-github --github-user=<user>` | assuming the token works |
| Build recipes from a PR | `eb --from-pr <N> --robot ...` | building only local copies while claiming "from PR" |
| Post a test report | `eb --from-pr <N> --upload-test-report --github-user=<user>` | `gh pr comment`, hand-written SUCCESS, gist API glue, paste of log tails |
| Open a PR (human) | `eb --new-pr` | random GitHub UI titles that break conventions |
| Inject checksums | `eb --inject-checksums` on the EasyBuild host | inventing hashes |

**Test reports:** the only maintainer-shaped evidence is the comment EasyBuild
itself posts (`Test report by @user` + gist). Log proof:

```text
Adding comment to easybuild-easyconfigs issue #<N>: 'Test report by @...
== Test report uploaded to https://gist.github.com/...
```

If that line is missing, the report was not uploaded. Do not claim SUCCESS
publicly by any other channel.

**PR surface ownership (precise):**

- Human owns title, body, review replies, and any `gh`/`gh api` mutation of
  issues or PRs. Default: **do not touch title or body at all** unless the
  human explicitly asks for a specific edit in the live turn.
- **Exception:** `eb --upload-test-report` may post the standard test-report
  comment and gist. That is the EB contribution workflow, not agent freestyle.
- Still forbidden: editing title/body via API, "improving" wording, posting
  prose that is not the EB test-report format, or dumping AI essay text into
  the PR (see "body is nearly empty and human" below).

Canonical contribution docs: https://docs.easybuild.io/contributing/

## Canonical sequence (do this order)

On the **configured EasyBuild host** (the site's build host, not the
laptop; not a random host without the foss generation installed):

```sh
# 0) Identity and token
eb --check-github --github-user=HaoZeke

# 1) Style + SHA256 on every easyconfig in the PR
eb --check-contrib CapnProto-….eb quill-….eb … eOn-….eb

# 1b) The diff a maintainer will see, before the PR exists
eb-stack recipe review CapnProto-….eb quill-….eb … eOn-….eb \
   --easyconfigs-repo ~/src/easybuild-easyconfigs --strict

# 2) Prefer an existing install prefix for the target generation
export EASYBUILD_PREFIX=$HOME/scratch/eb-foss-2026.1   # example: the prefix prior SUCCESS gists used
export MODULEPATH=$EASYBUILD_PREFIX/modules/all
# source site Lmod; set EASYBUILD_SOURCEPATH/BUILDPATH/TMPDIR on durable storage

# 3) Build from the PR head and upload the report
eb --from-pr <N> --robot --ignore-osdeps --force \
   --upload-test-report --github-user=HaoZeke
```

Notes on flags used in this site's campaigns:

- `--ignore-osdeps`: Arch (and similar) OS package names never match deb/rpm
  strings EasyBuild checks; confirm real headers/libs first.
- `--force`: rebuild PR software so the report is not "already installed"
  only; use when a prior FAILED run left modules behind.
- `--robot`: resolve the full dep graph from the robot tree + overlay.
- Do **not** start a from-scratch foss generation unless the prefix is empty
  and Rocky 9 is intentional (hours, not minutes).

eb-stack still owns planning (`package plan`, `recipe check`, fixtures). The
**upstream** gate after recipes exist is always `eb`, not a reimplementation.

### See the PR as a maintainer will (`recipe review`)

Maintainers run `eb --review-pr <N>`. It prints no patch. For each
easyconfig in the PR it finds the easyconfigs already in the repository for
the same software and prints a multi-way diff against them. A new easyconfig
that differs from its closest sibling by more than the version, the checksums
and the dependency versions reads as a large change, and that is where
pushback starts.

Run `eb-stack recipe review` after `recipe lint`, `recipe check` and
`eb --check-contrib` pass, and before the PR text is drafted. Point it at an
up-to-date easybuild-easyconfigs checkout on `develop`
(`--easyconfigs-repo`), the branch maintainers review against. It selects the
related files in `find_related_easyconfigs` order (exact version, then major
and minor, then major, then any; within each, same `versionsuffix` and
toolchain, then toolchain name, then nothing) and diffs the recipe against the
closest.

Read the output in this order:

1. **closest** and **also matched.** The version pattern and criterion say how
   close the match is. `any` version with criterion `vi` means the reviewer
   compares against an unrelated release; copy the structure of the nearest
   release by hand before trusting the counts. The closest file is first by
   reverse path sort, so `2.9.13` comes before `2.15.1`.
2. **expected** lines (version, checksums, toolchain version, dependency
   versions, source URLs that embed the version) need no defence.
3. **structural** lines are what the reviewer will ask about: a dependency
   added or removed, changed `configopts`, a changed `sanity_check_paths`.
   Each one needs a reason in the PR text or a comment in the recipe, and
   tree precedent when one exists (non-negotiable 3).
4. **gratuitous** lines are fixed, not defended: restore the sibling's
   parameter order, quoting, whitespace, description, homepage and comments.
   The report prints the sibling's form to copy. `--strict` exits 1 until
   none remain.

No related easyconfig is the normal result for a new package. Then the
reviewer has nothing to diff against, and the recipe has to read like a
sibling in a neighbouring package: copy the layout of the nearest package in
the same toolchain generation and easyblock.

`eb_recipe_review` is the same check over MCP. Re-run `recipe review` after
every fix from review feedback: a fix that reorders or rewraps lines shows up
as gratuitous differences against the sibling.

## Non-negotiables (each one has ended a PR)

1. **One toolchain generation per PR.** Never mix generations in a
   dependency list. `('PyTorch', '2.9.1', '', ('foss', '2024a'))` inside a
   foss-2026.1 recipe was rejected as a toolchain-generation mix and closed
   #26435. If the robot tree
   lacks a dependency on the target generation, port that dependency on its
   own generation-consistent recipe or trim the product until the closure is
   single-generation. Compiler-level libraries sit on the `GCCcore-X.Y.Z`
   matching the target generation; that placement stays single-generation.
2. **A recipe a maintainer cannot read is a recipe they will not merge.**
   Multi-page `preconfigopts` shell pipelines, staged sub-builds,
   `postinstallcmds` that rewrite rpaths and pkg-config prefixes were rejected
   outright in #26435 as unreadable and uncommented. If the
   build needs a staged component, make that component its own easyconfig
   (readcon-core became a standalone `cargo cinstall` recipe) instead of
   inlining its build.
3. **Comment every deviation from the default easyblock path** with the reason,
   and cite tree precedent when one exists. The accepted readcon-core recipe
   carries "same pattern as librsvg-2.61.0-GCCcore-14.3.0.eb with cargo-c" —
   maintainers verify against precedent, not against your reasoning.
4. **Disclose AI involvement** per the EasyBuild AI policy v1.0 (19 April 2026),
   <https://docs.easybuild.io/policies/ai/>. The contribution statement names
   three things: the tool, the model, and the extent of the use, and a human
   stays in the loop. One line is enough, in the shape of the policy's own
   examples: "I used eb-stack with gpt-oss-120b to edit the easyconfig
   formatting; I checked the diff and the test report." #26437's
   "Build-eval facilitated by gpt-120b and eb-stack." names the tool and the
   model and is thinner than the current policy because it does not state
   extent. Non-disclosure is discovered, not forgiven.
5. **Never re-add what develop already has.** Before adding any companion,
   check the robot tree at the target generation. A duplicate of an
   existing recipe reads as not having looked.
6. **Do not open, edit title/body, or freestyle-comment on the PR** via `gh`
   or the API. Prepare paste-ready text. The only automated PR comment path
   is `eb --upload-test-report` (see above).

## The accepted shape (#26480 and every sampled merged PR)

- **Small file count.** Sampled merged new-software PRs carry 1-4 files;
  #26480 carries five. One software plus its new-to-develop companions is the
  ceiling; unrelated packages go in separate PRs.
- **Title format is mechanical:** `{moduleclass}[toolchain/version] Name
  vX.Y.Z`. Multiple classes or toolchains join with commas:
  `{chem,lib}[foss/2026.1,GCCcore/15.2.0] eOn v2.17.1 and deps`.
- **The body is nearly empty and human.** Default template from
  `eb --new-pr`: the created-using line, optional one short factual line
  ("Backported from 2025b"), mandatory AI disclosure. That is the whole
  body. **Test reports, not prose, prove the recipes build.**

  **Banned in PR title, body, and review replies (agent-drafted or posted):**
  - Architecture essays, feature marketing, "this PR adds a robust…" filler
  - Bullet novels of design rationale, claim ladders, or internal host paths
  - LLM tells: "I'd be happy to", "happy to help", "in summary", "in
    conclusion", "comprehensive", "leverages", "streamlines", "ensures",
    "seamless", emoji, fake enthusiasm, apologetic padding
  - Process narration ("agent fixed", "campaign established", vault IDs,
    internal hostnames, "as an AI")
  - Invented reviewer-facing status that is not a real SUCCESS gist link

  If a maintainer needs background, put it in chat or a vault note — not in
  the public PR. When asked to draft wording, match HaoZeke-short past PRs:
  dry, sparse, no sales pitch. Prefer leaving the body alone over expanding
  it.
- **Trim the product before porting the world.** The fat eOn product needed
  torch, xtb, and a serve stack; the accepted recipe builds the core client
  with `-Dwith_rgpot=true` and lets engines load at runtime via dlopen. A
  smaller product that builds beats a complete one that does not; later
  PRs can grow it.
- **Choose the lowest sufficient toolchain.** Pure C/C++/Rust libraries with
  no toolchain-lib dependency go on `GCCcore` (CapnProto, quill,
  readcon-core, rgpot); only recipes needing MPI/BLAS/FFTW sit on full
  `foss`. See also https://github.com/easybuilders/easybuild/wiki/Review-process-for-contributions#toolchain

### Dependency toolchains on foss apps (#26480 / casparvl)

On a **foss** (or other high-level) easyconfig, **do not hard-code** the
dependency toolchain as `('', ('GCCcore', 'X.Y.Z'))` for pure GCCcore libs.
That is reserved for exceptional cases (e.g. defining `foss` itself).

Robot walks the **same toolchain and all subtoolchains** (`foss` →
`gfbf`/`gompi`/… → eventually `GCCcore`). Plain deps are enough:

```python
# WRONG on foss/2026.1 — casparvl #26480
('quill', '11.1.0', '', ('GCCcore', '15.2.0')),

# RIGHT — robot finds quill-*-GCCcore-15.2.0.eb via subtoolchains
('quill', '11.1.0'),
```

Companion easyconfigs still **live** on `GCCcore` (lower toolchain for reuse).
Only the **consumer** recipe must not pin them.

Before claiming ready: `eb --review-pr <N>` and dry-run the top-level
easyconfig with `--robot --dry-run-short` and confirm GCCcore modules resolve
without 4-tuples.

### Prefer unit tests when they exist (#26480)

- CMake: build tests on + `runtest = True` (CMakeMake maps that to `ctest`).
  Parameter name is **`runtest`**, not `runtests`.
- MesonNinja: `runtest = 'meson'` and
  `testopts = 'test -C %(builddir)s/easybuild_obj'` (see xtb easyconfigs).
- If a tiny FS/clock-sensitive subset fails, exclude with quoted `-E` and a
  one-line comment; do not disable the whole suite.
- Do not ship `-Dwith_tests=false` / `QUILL_BUILD_TESTS=OFF` without a
  measured reason written as a short comment.
- **If the package's own test build is broken for the product shape you
  ship, do not EB-patch around it.** Fix the package upstream, cut a
  **minor** release, and point the easyconfig at that release. #26480
  rgpot: `with_rpc_client_only=true` + `with_tests=true` fails configure
  (`rgpot_bridge_dep` typo) and link (UnitsTest needs `rgpot_core`, not
  built in client-only). Answer is rgpot 2.5.2+, not a `.patch` in the PR.

### No easyconfig patches for upstream bugs (#26480)

- EasyBuild patches are for site/toolchain glue, not for fixing the
  software under test when you control the release.
- Package bug → fix upstream → tag minor → bump `version` + `checksums`.
- Never ship a broken `with_tests=true` behind a one-line meson patch
  "so the PR looks green."

### Do not invent RPATH with patchelf (#26480 readcon)

`patchelf --force-rpath --set-rpath '$ORIGIN'` overrides EasyBuild's RPATH
policy (`--rpath` default True since EB 5) and discards whatever the
toolchain wrote. It was only "working" because EB's sanity check looks for
a literal `(RPATH)` section via `readelf -d` — inventing `$ORIGIN` faked
that section without fixing any real dependency.

For cargo-c installs (readcon-core):

1. Check `readelf -d lib….so | grep NEEDED`. If the only non-system deps
   are `libgcc_s` / `libc`, modules + GCCcore already resolve them.
2. cargo-c does **not** go through EB RPATH link wrappers, so the installed
   `.so` often has **no** RPATH section. EB then fails sanity with
   `No '(RPATH)' found` when `--rpath` is on (default since EB 5).
3. **Correct fix:** drop patchelf, set the documented easyconfig knob
   `check_readelf_rpath = False` with a one-line reason. Tree precedent:
   QEMU, table2asn, Dakota, HPCToolkit.
4. Do **not** gate a fake `$ORIGIN` rewrite with `%(rpath_enabled)s` —
   that still clobbers policy when rpath is on.
5. readcon-core stays a **required** eOn dep (`.con` I/O via
   `dependency('readcon-core')` in `client/meson.build`); the RPATH ding
   is not a reason to drop the package.

## Recipe style the linter will not fully catch

- Use tree idioms: `github_account` + `GITHUB_SOURCE`, `SOURCE_TAR_GZ`,
  `%(version)s`, `%(pyshortver)s`, `SHLIB_EXT`, `sanity_check_paths` with
  both `files` and `dirs`, `sanity_check_commands` that run the binary and
  import the module, `moduleclass` last.
- `checksums` in source order, patches after sources.
- Dependencies alphabetical within builddependencies/dependencies, tuple
  toolchain form only when it differs from the recipe toolchain.
- `binutils` is a builddependency on every GCCcore recipe.
- Cargo recipes: `unset RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER` when
  wrappers must go; never `export RUSTC_WRAPPER=` (empty value still counts
  as a wrapper executable). Keep `CARGO_HOME` inside the build directory.
- Patch files start with a prose header: what breaks, why, author line.
  Keep the diff minimal and the filename
  `Name-version_what-it-fixes.patch`.

### pretestopts / testopts are shell (campaign #26437)

EasyBuild concatenates `pretestopts` + `test_cmd` + `testopts` and runs them
**through a shell**. Regex metacharacters in `-E` patterns must be quoted or
the shell eats them.

```python
# BROKEN — shell pipe; test step fails before PRRTE/slots matter
testopts = (
    "-L deterministic -j %(parallel)s --output-on-failure "
    "-E unit_test_message-r12|unit_test_new_drivers_mpi-r16"
)

# FIXED — quotes survive into the shell command
testopts = (
    "-L deterministic -j %(parallel)s --output-on-failure "
    "-E 'unit_test_message-r12|unit_test_new_drivers_mpi-r16'"
)
```

Verify with the `full command` line in the EasyBuild log before diagnosing
ctest failures. Prefer short lines that still keep the quotes over E501
"fixes" that strip them.

OpenMPI 5 / PRRTE under parallel ctest: multi-rank jobs hit "not enough
slots" when `ctest -j N` launches concurrent `mpiexec`. Tree precedent
(netCDF, OTF-CPT):

```python
pretestopts = 'export PRTE_MCA_rmaps_default_mapping_policy=:oversubscribe && '
```

Do not gut the deterministic suite to hide slot exhaustion. Oversubscribe and
correct quoting are both required when both apply.

OpenBLAS test threads: the OpenBLAS easyblock (easybuild-easyblocks develop,
`test_step` in `easybuild/easyblocks/o/openblas.py`, PR #3936) already puts
`export OMP_NUM_THREADS=N && export OPENBLAS_NUM_THREADS=N && `, with N the
build's parallelism, in front of `make tests` and `make lapack-test`, and
leaves out each variable that `pretestopts` names. Do not add either one to an
OpenBLAS recipe to get that limit. A recipe that needs another value sets both,
because an OpenMP build of OpenBLAS reads
`OMP_NUM_THREADS` and a pthreads build (`USE_OPENMP=0`) reads
`OPENBLAS_NUM_THREADS` first:

```python
pretestopts = 'export OMP_NUM_THREADS=1 && export OPENBLAS_NUM_THREADS=1 && '
```

With only `OMP_NUM_THREADS=1` in `pretestopts`, the easyblock still exports
`OPENBLAS_NUM_THREADS=N`, so a pthreads build runs its tests with N threads.

## PR lifecycle (after the human opens it)

1. `eb --new-pr` creates the PR; a bot posts a diff against the closest
   existing easyconfig. That diff is the first review artifact: a clean,
   small diff against a merged sibling recipe is the strongest acceptance
   signal.
2. Contributor evidence: `eb --check-contrib` then
   `eb --from-pr <N> --robot --upload-test-report --github-user=<user>`
   (plus `--ignore-osdeps` / `--force` as site needs). A PR without a
   SUCCESS test report does not move.
3. Community bot testing: `@boegelbot please test @ jsc-zen3` (maintainers
   often trigger it themselves).
4. A maintainer reproduces SUCCESS, replies "Going in, thanks @author!" and
   merges. The PR itself runs no CI; test reports decide acceptance.

## Producing the test report (where the hours actually go)

### Decision zero: stack reuse vs empty prefix

| Path | When | Wall time |
|------|------|-----------|
| **Reuse site prefix** (eOn-style) | A prior SUCCESS gist or known `EASYBUILD_PREFIX` already has the foss/GCCcore generation | minutes for the PR packages only |
| **Rocky 9 empty prefix** | Host cannot bootstrap (e.g. glibc 2.43 + binutils 2.45 gprofng), or no generation installed | hours (M4 → GCCcore → full foss → PR packages) |

Find the prefix from a prior author test-report gist (`buildpath` /
`installpath`). `eb --show-config` prints the *default* configuration, not
what past runs used. An empty default installpath says nothing about what
exists elsewhere on the host.

Campaign proof:

- #26480 eOn: reuse `~/scratch/eb-foss-2026.1` → SUCCESS 5/5 in ~9 min via
  `eb --from-pr 26480 --upload-test-report`.
- #26437 QMCPACK: empty Rocky bootstrap wasted a day; same prefix + fixed
  recipes → SUCCESS 2/2 in ~12 min via `eb --from-pr 26437 --upload-test-report`.

### Host and container traps

- **Bleeding-edge hosts break the bootstrap, not the app build.** glibc
  >= 2.43 breaks gprofng in binutils <= 2.45 (`CALL_UTIL` + `_Generic`
  macros). Upstream HEAD already parenthesizes `CALL_UTIL`; do not open a
  novel binutils PR. Use an installed generation or Rocky 9
  (`skills/new-package/container/rocky9`).
- **Container runs need** `--cap-add=NET_RAW` (Perl Net-Ping) plus
  `OMPI_/PRTE_ALLOW_RUN_AS_ROOT*` and
  `EASYBUILD_ALLOW_USE_AS_ROOT_AND_ACCEPT_CONSEQUENCES` from
  `examples/targets/local-podman.toml`. Keyring for upload must be installed
  **inside the same container** that runs `eb` (image venv does not keep
  one-shot `pip install`s).
- **OS dependency checks know deb/rpm names only.** On Arch, verify real
  files, then `--ignore-osdeps`.
- **Uploads use python keyring only** (no env token fallback).
  `eb --check-github --github-user=<user>` before the long build.
- **The PR head moves.** Re-fetch before fixture freezes and before
  `--from-pr`. A report for superseded recipe versions is wasted work.

### After a FAILED public report

FAILED gists stay on the PR. Fix recipes, re-run the **same**
`eb --from-pr <N> --upload-test-report` path, and supersede with SUCCESS.
Do not delete comments or invent a manual "actually it works" post.

## How eb-stack output maps onto this

- `package plan` / `package bump` emit the conventional `.eb`; `recipe
  format`, `recipe lint`, and `recipe check` must pass against the robot
  tree plus the draft overlay before any PR text is drafted. `recipe review
  --strict` against a `develop` checkout follows them and reports no
  gratuitous difference from the closest sibling.
- Then run **`eb --check-contrib`** on the EasyBuild host. `recipe lint`
  reports the easyconfigs CI lint (F541, W605, W291), the check-contrib
  pycodestyle codes (E501, E2xx), the test-suite checks and the review
  conventions (`EB_*`), with an explicit `clean` flag, without relying on
  `eb --check-contrib`; it merges `eb --check-contrib` when `eb` is on `PATH`. That merge is not a substitute for running the
  contribution check on the host before PR text. A reviewer fix follows
  `skills/easybuild-dos-donts/SKILL.md`: read the whole file, apply every
  requested change (grep every occurrence; `eb_recipe_edit` will not write a
  repeated match unless `replace_all` is set), run lint and check, and show
  the diff. EasyBuild templates (`%(name)s`, `%(version)s`, `%(builddir)s`)
  stay templates. An f-string is only for a Python constant such as
  `SHLIB_EXT`, and never without a placeholder.
- The claim ladder constrains the PR wording: `resolves` alone justifies only a
  draft PR; write "built and sanity-checked on <target>" only when a
  campaign established `builds`/`binary-verified` there, and name the
  toolchain generation it ran on. #26435 claimed a 2026.1 recipe set from a
  2024a build evidence base; reviewers noticed immediately.
- Freeze the exact PR file set as a fixture tree (see
  `fixtures/eon_core_rgpot/`, `fixtures/qmcpack_foss_2026_1/`) with tests
  asserting the non-negotiables: single-generation dependency closure, no
  staging parameters, required configopts, shell-safe testopts, and
  contribution-critical flags. Regressions against a live upstream PR are
  then caught before the human pushes an update.

## Not this skill: EESSI

Getting a recipe into the EESSI software layer is a **separate** track with its
own skill, `skills/eessi-extend/SKILL.md`: test through the `EESSI-extend`
module, then add an easystack entry and open a PR to `EESSI/software-layer`.
Keep the two apart. An easyconfigs PR body never mentions EESSI deployment, and
a software-layer PR never restates easyconfig content. A SUCCESS test report
from this skill does not establish `eessi-verified`; the EESSI compatibility
layer supplies a different sysroot.

## Internal campaign notes (vault)

- eOn #26480: `Software/eOn/easybuild-pr-26480-core-rgpot-2.17.2-campaign.org`
- QMCPACK #26437: `Software/eb-stack/easybuild-pr-26437-qmcpack-test-report-campaign.org`
- Host ladder: `Software/eb-stack/easybuild-test-report-host-lessons-2026-07-18.org`

## Related

- `skills/verify-recipe/SKILL.md` — the pre-build evidence a reviewer asks for
- `skills/site-consume/SKILL.md` — building the PR at a site through `--from-pr` before it merges
- `skills/easybuild-dos-donts/SKILL.md` — the short form of the rules here
