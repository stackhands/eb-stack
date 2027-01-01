---
name: eb-stack-golden-replay
description: Regenerate the SeisSol 1.3.2 foss-2025a overlay unattended. Use after the package-bump packset pin, or to check that a tool-repair still emits the overlay.
---

# Compose the SeisSol overlay

Do not hand-edit a `.eb` file. Fix the emitter or the package TOML instead.
See `skills/tool-repair/SKILL.md`. Do not write a helper script.

First commands, before any `package bump`:

```sh
PACKSET_URL=http://127.0.0.1:8761
PACKSET_WORKSPACE=git:github.com/stackhands/eb-stack
packset pin
ljos search bump
```

Then `eb-stack package bump` the parent. This overlay is a generation
retarget (`generation_retarget=true`). Each `companion=` line is a full
`eb-stack package ...` command: `eval` the text after `companion=`. Then
`eval` `re_run=`. Stop only when the parent exits 0. Do not write a
helper script and stop. A `version_only=true` bump is not this overlay;
see `skills/annual-bump/SKILL.md`.

## What compose must emit

Site generation is `foss-2025a`. ASAGI stays at 1.0. easi becomes 1.7.0.
PSpaMM becomes 0.3.1 on `gfbf-2025a`. SeisSol becomes 1.3.2.

Required facts live in `check-overlay.sh`. A missing file, leftover
ImpalaJIT, stale commit, or default `import pspamm` is a tool defect.

`HOST_ARCH=hsw` is an upstream CMake default in `seissol.toml`. Do not
retarget it to the compilation machine.

## Standing memory

The pinned set `package-bump` defines the operating rules. Atoms:
`examples/ljos-packet/package-bump.jsonl`. Instructions card:
`examples/ljos-packet/package-bump.instructions.md`.

## Claims

This replay establishes `resolves` plus `artifact-checked`. It does not
establish `builds`.

## Related

See `skills/annual-bump/SKILL.md` for the bump command.
See `skills/verify-recipe/SKILL.md` for checksum class and source claims.
See `skills/tool-repair/SKILL.md` when emit disagrees with the golden.
See `skills/site-consume/SKILL.md` for site generation and building a recipe at a site.
