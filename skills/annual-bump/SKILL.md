---
name: eb-stack-annual-bump
description: Retarget an existing EasyBuild easyconfig to a new toolchain or application version using a canonical EasyBuild-origin manifest, CycloneDX software bill of materials (SBOM), Resolvo dependency lock, stack-policy fallback, deterministic recipe emission, and the persisted lead/worker remote build campaign. Use for annual stack rebuilds and package version bumps.
---

# Bump an EasyBuild package

Use this skill only when an EasyBuild recipe already exists. Use `skills/new-package/SKILL.md` for conda-forge or Spack imports.

When a **new-package** plan hits a robot hole for software that already has an
EasyBuild recipe at another generation, declare a catalog entry with
`provider = "easybuild-bump"` (see `examples/package-catalog/mixed-providers.toml`
and `skills/new-package/SKILL.md`). The closure planner runs this same prepare
-> Resolvo -> emit pipeline for that companion; do not replace the existing
recipe with a foreign archive of a different artifact identity.

## Which binary

`eb-stack package --help` must list `inspect`, `plan`, and `bump`. A binary
whose top-level help lists `solve`, `bump`, and `check-recipe` is stale.
Use the current checkout on the configured builder. Do not use a stale
`eb-stack` on PATH unless that check passes.

Robot trees and `--out-dir` live on that builder. Do not `test -d` those
paths on this machine. The pinned packset `package-bump` states the same
contract (`ljos search bump`). That pack also carries the review-fix lessons:
EasyBuild templates versus f-strings, apply a review comment to every
occurrence, and run `recipe lint` before calling the fix done. Those are pack
atoms, not `ljos prefer --user` rows.

## Mechanical contract

`package bump` parses the source EasyBuild recipe into the same canonical model used by new packages, retargets its toolchain or application version, solves its dependencies with Resolvo, and writes a bundle containing:

- `package.plan.json` with `origin = easy-build`;
- `package.sbom.cdx.json`;
- `locks/default.lock.json`;
- the retargeted `.eb` file under conventional letter/name layout.

The source recipe provides dependency floors. The target robot trees provide candidates. Resolvo chooses one hierarchy-compatible closure. Do not bypass this by manually copying target dependency versions into a standalone output file.

Those floors hold only within one generation. A dependency version in an easyconfig is an exact pin for the generation the recipe was written against, and EasyBuild has no notion of a minimum, so a pin carried across generations states a requirement the package never made. `package bump` keeps the floors for a version bump inside one generation and drops them when the toolchain moves, leaving hierarchy filtering and `prefer_newer` to pick what the target generation provides. Without that, a move onto an older generation fails on a floor no released version there can satisfy.

Dropping the floor is the fallback, not the answer. The real lower bound lives in the foreign manifest, and that is where to get it when the retarget matters:

- run `package inspect --format spack` or `--format conda` on the upstream Spack `package.py` or conda-forge recipe for the same package, and read the `constraint` fields in `package.plan.json`; they keep the `when` conditions and the source line each bound came from;
- failing that, read the bound out of the project's own build system (`find_package(Foo x.y REQUIRED)`, a `pyproject.toml` requirement) and record it in package policy as a `[[dependencies.requirements]]` entry with a `constraint`, which is a real package constraint rather than a site preference;
- say in the PR or campaign note which of the two the bound came from. "The older generation carries an older version" is not evidence that the older version is enough.

## Run a toolchain bump

```sh
eb-stack package bump \
  --source GROMACS-2024.4-foss-2023b.eb \
  --toolchain foss/2024a \
  --easyconfigs "$EB_EASYCONFIGS" \
  --stack-policy stacks/site.toml \
  --out-dir work/gromacs-2024a
```

`--easyconfigs` is repeatable. Put the upstream tree first and a site overlay after it.

`--package-config` is repeatable and applies after the source recipe is parsed.
Use it for extras the old file never declared: a Python `options.modulename`
when the import path is not the package name, a `local_commit_id` after a
version bump cleared the old git identity, CMake `config_options`, extra
`[[dependencies.requirements]]`, and `exclude_from_solve` for a dep the new
version dropped. See `examples/packages/seissol.toml` and
`skills/golden-replay/SKILL.md`.

A version bump without `--source-checksum` clears the old digest to `''` and
clears `local_commit_id` / a literal `git_config` commit hash. That is
required: the previous tarball's hash is not a claim about the new artifact.
Pass `--fetch-checksums` to download each `sources` entry from the recipe's
`source_urls`. The download writes the SHA-256 into the recipe and the software bill of materials (SBOM).
A git checkout, a missing URL, or a failed download stays empty and is listed in
`sources.fetch.json` and as a `source:fetch` residual. On an EasyBuild host,
`eb --inject-checksums` downloads the same artifact. A checksum copied from
conda-forge or Spack belongs to that artifact class
(`skills/verify-recipe/SKILL.md`).

A dependency with no candidate on the target generation after a version bump
is dropped from the emitted recipe and recorded as a
`version-bump-dropped-dep` residual. The same drop happens for names listed
in `exclude_from_solve`. Lock selections that the source file never declared
are inserted.

## When the target generation cannot build anything

Before bumping onto a generation, know whether that generation still works. A
composite toolchain can be installed, loadable, and completely unbuildable.

The symptom is a failure in the *prepare* step, seconds in, before anything is
unpacked, naming two lists that differ by one element:

```text
List of toolchain dependency modules and toolchain definition do not match
(found [<what the toolchain module depends on>] vs expected {<what the class wants>})
```

The framework builds the expected set from the toolchain class hierarchy and
compares it against the *direct* dependencies of the toolchain module, matching
on module name. So a framework release that splits or renames an element, or a
toolchain module that was written before such a split, breaks every package on
that generation at once. Three properties make it unfixable from a consumer
recipe: only direct dependencies count, the compiler element cannot be treated
as optional, and matching ignores versions and suffixes. No easyconfig
parameter reaches the check.

Diagnose it by reading the two lists rather than the package: the difference is
the element, and the fix is a toolchain module that carries it. That usually
means moving onto a generation that already does, not rebuilding a family
upstream has deprecated. Check the module class as a quick tell of which shape
a given module is (a compiler-only module and a full composite of the same name
are different things across such a split).

This is not a bump failure and the recipe under it is usually fine. Say so, or
the next person re-debugs the package.

## Stack pins and fallback

Express EESSI or site-stack preferences in the stack policy, not in post-processing:

```toml
schema_version = 1
name = "eessi-compatible"

[toolchain]
name = "foss"
version = "2024a"

[[pins]]
name = "HDF5"
version_requirement = "==1.14.3"
mode = "preferred"
source = "EESSI stack"
```

Pins may also set `toolchain = { name = "...", version = "..." }` and
`versionsuffix = "..."` to select an exact EasyBuild artifact. Omitted fields
remain unconstrained. `preferred` asks Resolvo to select the complete identity
and records whether it fell back. `locked` makes the pin mandatory.
Compatibility metadata is not build evidence: if a preferred or locked
selection fails on the build target, the lead drives the classified repair loop
and may change the policy only with evidence.

Use repeatable `--dep NAME=VERSION` only for a package-specific hard override. It is folded into the solve as a locked pin and appears in the lock evidence.

## Run an application version bump

```sh
eb-stack package bump \
  --source GROMACS-2024.4-foss-2023b.eb \
  --toolchain foss/2024a \
  --version 2025.0 \
  --source-checksum SHA256 \
  --easyconfigs /path/to/robot \
  --stack-policy stacks/site.toml \
  --out-dir work/gromacs-2025
```

Verify source URLs, checksum ordering, and patch applicability for an application version change. Resolvo handles the dependency closure; it cannot verify that an old patch applies to new source.

## Verify the bundle

```sh
eb-stack recipe format work/gromacs-2024a/easyconfigs/g/GROMACS/*.eb
eb-stack recipe lint work/gromacs-2024a/easyconfigs/g/GROMACS/*.eb
eb-stack recipe check \
  --recipe work/gromacs-2024a/easyconfigs/g/GROMACS/GROMACS-2024.4-foss-2024a.eb \
  --easyconfigs /path/to/robot \
  --easyconfigs work/gromacs-2024a/easyconfigs
```

Inspect `locks/default.lock.json` for selected versions and pin fallback outcomes. Compare the emitted recipe with its source and require an explanation for every change outside toolchain, dependency versions, requested application version/checksum, and mechanical formatting.

For a multi-package stack, solve the full candidate set separately:

```sh
eb-stack stack solve \
  --easyconfigs work/overlay \
  --easyconfigs /path/to/robot \
  --stack-policy policy.json \
  --baseline-easyconfigs /path/to/old-generation \
  --baseline-toolchain-version 2023b \
  --lock-out work/stack.lock.json \
  --sbom-out work/stack.cdx.json \
  --build-list-out work/build.list \
  --stack-diff-out work/stack.diff.md
```

## Build and repair

Use the layered target configuration and persisted campaign described in `skills/new-package/SKILL.md`:

```sh
eb-stack target doctor --config targets/base.toml --config targets/site.toml --target site-builder
eb-stack campaign run \
  --bundle work/gromacs-2024a \
  --config targets/base.toml \
  --config targets/site.toml \
  --target site-builder \
  --state work/gromacs-2024a.campaign.json
```

Keep the foreground campaign under the site's normal terminal or service
supervisor. Inspect it from another shell. If the controller exits, confirm
that its routed workload is absent before rerunning the same state; the
OS-backed state guard releases automatically, while a remote workload can
survive its controller.

The lead classifies each failure and drives recipe, policy, or target repair. Workers coordinate through `campaign finding claim` and `campaign finding resolve`; they never edit campaign JSON or work the same finding concurrently. Re-run the campaign until the requested claim rung is green.

Build failure classes are evidence, not solver contradictions. A SAT-compatible dependency set can still fail to configure, compile, link, test, install, or pass sanity checks on a specific target.

## Claims

Report independently:

1. `resolves`: the bump bundle contains a successful Resolvo profile lock.
2. `builds`: the emitted EasyBuild recipe installs on the configured target.
3. `binary-verified`: declared post-build commands run successfully.

A successful `package bump` establishes only `resolves`. Never claim `builds` from recipe parsing, a dry run, or solver output.

Keep one reviewable recipe set per contribution. Do not open or mutate public issues or PRs; return paste-ready material to the human owner.

## Related

- `skills/verify-recipe/SKILL.md`: verify the emitted recipe before building it
- `skills/tool-repair/SKILL.md`: when the emitted recipe needed a hand correction
- `skills/site-consume/SKILL.md`: getting the result built at a site
- `skills/upstream-pr/SKILL.md`: getting it merged upstream
- `skills/golden-replay/SKILL.md`: SeisSol overlay from bump + package.toml only
