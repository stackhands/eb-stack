# eb-stack agent reference

Complete skill index, v1 CLI/MCP catalog, and extended test/docs notes complementing the root contributor guide.

## Public skills

| Work | Skill |
|---|---|
| conda-forge or Spack: new EasyBuild package | `skills/new-package/SKILL.md` |
| existing `.eb`: new toolchain/application version | `skills/annual-bump/SKILL.md` |
| prove an emitted or edited recipe before building | `skills/verify-recipe/SKILL.md` |
| upstream easybuild-easyconfigs PR / test report | `skills/upstream-pr/SKILL.md` |
| EasyBuild do/don't (incl. #26435 class) & review fixes | `skills/easybuild-dos-donts/SKILL.md` |
| fix a wrong easyblock (Python module) | `skills/easyblock-fix/SKILL.md` |
| build an upstream recipe at a site without forking | `skills/site-consume/SKILL.md` |
| EESSI-extend test / EESSI software-layer PR | `skills/eessi-extend/SKILL.md` |
| generated output needed a hand correction | `skills/tool-repair/SKILL.md` |
| regenerate the SeisSol golden overlay | `skills/golden-replay/SKILL.md` |
| inspect a foreign recipe | `skills/package-inspect/SKILL.md` |
| plan a package against a fixture robot | `skills/package-plan/SKILL.md` |
| bump an existing easyconfig | `skills/package-bump/SKILL.md` |
| write a CycloneDX SBOM from a stack lock | `skills/stack-sbom/SKILL.md` |
| report modules shared by open pull requests | `skills/pr-overlap/SKILL.md` |
| serve commands over stdio MCP | `skills/mcp/SKILL.md` |

## Version-one CLI and MCP catalog

```text
package  inspect | plan | bump | latest
recipe   easyblock | templates | hierarchy | check | lint | format
stack    solve | sbom | order | easystack | sections | from-commit | gap | provided | shadow | batch | shard | capacity | footprints | admit | arch | files | generation | cuda-cc | known-failures | oom | bot-classify
target   list | doctor
campaign run | status | finding claim | finding resolve
repro    summary
ledger   append | head | tiles | find | show | verify | backfill | anchor | verify-anchors | project
easyblock-reach
pr-overlap
rebuild-set
component-reach
mcp
```

The MCP catalog mirrors these commands with `eb_`-prefixed tools. Recipe file tools (`eb_recipe_read`, `eb_recipe_list`, `eb_recipe_edit`, `eb_recipe_apply_suggestion`, `eb_recipe_diff`, `eb_recipe_write`, `eb_recipe_grep`, `eb_dep_versions`), easyblock dry-run, module lint, build log, and build test are MCP-only. `eb_build_test`, `eb_easyblock_dry_run`, and `eb_campaign_run` run only when started with `EB_STACK_ALLOW_BUILD=1`.

## Test slices and non-pixi docs

- `cargo test --locked --lib` runs the library slice; `.github/workflows/ci_test.yml` splits `--test <name>` runs by domain (known bumps, packaging fixtures, foreign adapters, package bundles, catalog/closure/source discovery, profile emission, target routing, campaign state, CLI, MCP).
- `real_tree_scale` requires `EB_EASYCONFIGS` (populated via `scripts/fetch-upstream-trees.sh` + `env.sh`, exercised by the `Upstream trees` workflow with `cargo test --include-ignored`).
- `cargo test --locked --test llms_txt` mirrors `python3 scripts/gen-llms-txt.py --check`.
- `tests/property` and `tests/generation` are pytest modules gated on `EB_STACK_BIN` and `EB_EASYCONFIGS`.
- Without pixi, set `EB_STACK_DOCS_PYTHON` to a venv with `sphinxcontrib_rust`, run `emacs -Q --batch --load export.el` from `docs/`, `scripts/gen-rust-api.sh`, and `scripts/sphinx-build-docs.sh`.
