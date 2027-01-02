# Agent driver contract for eb-stack

Use the matching public skill under `skills/` (full 18-skill index in `docs/maintainer/agent-reference.md`) and execute through the requested claim rung. Two skills act as cross-cutting gates: `skills/verify-recipe/SKILL.md` before any build or push, and `skills/tool-repair/SKILL.md` whenever emitted output required a manual fix.

## Canonical procedure

1. Run `eb-stack package inspect|plan|bump`; do not use removed flat commands.
2. Treat `package.plan.json` as the canonical build manifest, `package.sbom.cdx.json` as the planned SBOM, and `locks/*.lock.json` as Resolvo evidence.
3. Emit one `.eb` file per product profile; keep the default profile unsuffixed and match neighboring GROMACS/LAMMPS conventions.
4. Run `eb-stack recipe format|lint|check` on emitted recipes. `recipe lint` checks syntax (`E999`), easyconfigs CI lint (`F541`, `W605`, `W291`), pycodestyle (`E501`, `E225-E228`, `E231`), easyconfigs test-suite checks (`EB_PY_NO_USER_SITE`, `EB_SANITY_PATHS_SHAPE`, `EB_LOCAL_VAR_NAMING`, `EB_REDEFINED_PARAM`, `EB_CHECKSUM_COUNT`), and review conventions (`EB_FMT_*`, `EB_SHLIB_HARDCODED`, ...), merging `eb --check-contrib` when `eb` is installed. `recipe check` needs at least one easyconfigs path.
5. Run `eb-stack target doctor` before a build campaign.
6. Run or resume `eb-stack campaign run` on the configured EasyBuild target until the requested claim rung is established.
7. Coordinate workers via `campaign finding claim|resolve`; never edit campaign JSON directly or steal an owned finding.
8. For upstream easyconfigs PRs, run `eb --check-contrib` and `eb --from-pr <N> --robot --upload-test-report` on the build host (`skills/upstream-pr/SKILL.md`); do not invent substitutes.

## Review fixes

Read the whole recipe file, apply requested changes at every occurrence, run `eb-stack recipe lint` and `eb-stack recipe check`, and show the diff. Keep EasyBuild templates (`%(name)s`, `%(version)s`, `%(builddir)s`) as templates; use f-strings only for Python constants like `SHLIB_EXT` with a placeholder (`skills/easybuild-dos-donts/SKILL.md`). Never declare done while lint findings remain, and never post PR comments directly.

## Non-negotiables

- Dependency versions, hierarchy choices, site pins, and fallbacks belong inside Resolvo; `--dep` overrides become locked solver pins.
- SAT compatibility is not build evidence. The lead owns classified target/recipe/policy repair and repeats campaigns through verification.
- Fix code and recipes under test; never drop assertions, dependencies, checksums, sanity checks, or tests to clear a failure.
- Run EasyBuild installs on the configured target/scheduler with `EASYBUILD_TMPDIR` on durable storage.
- Report `resolves`, `builds`, `binary-verified`, and `eessi-verified` separately: a plan proves only `resolves`; a build without declared verification is not `binary-verified`; `eessi-verified` belongs to `skills/eessi-extend/SKILL.md`.
- Public issue and PR surfaces belong to the human operator; prepare paste-ready drafts and evidence without mutating remote issues or PRs.
- No affected suite may remain red in a completion claim.

## Build, test, lint, and docs

Rust >= 1.90 is the minimum; run builds and tests on the configured build machine when local compilation is prohibited.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo package --locked
uvx prek run -a
pixi run -e docs docbld && scripts/check-doc-links.sh docs/build
python3 scripts/gen-llms-txt.py --check
```

See `docs/maintainer/agent-reference.md` for the complete skill table, v1 CLI/MCP command catalog, test slices, and non-pixi docs build notes.
