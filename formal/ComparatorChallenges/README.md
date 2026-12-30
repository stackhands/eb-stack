# Comparator challenges

`formal/ComparatorChallenges/Model.lean` is the shared vocabulary.
Each challenge module imports this vocabulary and proves each statement independently.
`formal/FuzzInputs.lean` imports the same vocabulary and proves those statements.
[Comparator](https://github.com/leanprover/comparator) checks that both modules state the same theorems and that the solution uses only `propext`, `Quot.sound` and `Classical.choice`.

| Challenge | Theorems |
|---|---|
| `Scratch.lean` | `scratch_gate_stays_inside`, `scratch_gate_refuses_nul`, `scratch_gate_refuses_absolute`, `scratch_gate_refuses_leaving_link` |
| `FuzzStep.lean` | `fuzz_limit_is_bounded`, `corpus_then_empty_replayed` |
| `Codecs.lean` | `percent_escape_is_hex`, `pep508_keeps_pin_after_extras`, `pep508_extra_is_marker_name`, `long_digits_stay_numeric`, `remote_patch_name_is_segment`, `spack_double_equals_is_exact`, `wide_components_saturate`, `series_ceiling_open_at_u64_max`, `open_series_stays_below_earlier_successor`, `family_split_needs_boundary` |
| `Paths.lean` | `recorded_osv_stays_inside`, `patch_level_probe_stays_inside`, `dot_component_is_one_strip_level` |

Each `.json` file names the challenge module, the solution module, the theorem names and the permitted axioms.

## Run the check

`pixi run -e dev comparator` runs Comparator.
`pixi run -e dev comparator-fallback` runs the fallback.
`pixi run -e dev formal` runs the Lean 4, Temporal Logic of Actions and Comparator checks together.

Install `comparator`, `landrun` and `lean4export` on `PATH` to use Comparator.
Lean 4.34.1 is the pinned toolchain, so use the standalone Comparator.
`COMPARATOR` names another Comparator binary.

The same check by hand, from `formal/`:

```sh
lake build
lake env comparator ComparatorChallenges/Scratch.json
```

## Fallback

`tests/comparator.rs` uses its fallback when `comparator` is absent from `PATH`.
The fallback builds both modules with `lake build`.
It then exports each challenged theorem from the challenge module and from the solution module with `formal/ExportStatement.lean`.
The export holds the theorem's type, the declarations that type uses, and the axioms its proof uses.
The fallback compares the two statements line by line and refuses any axiom outside the permitted list.
The exports are written to `target/tmp/comparator-fallback/`.

`EB_STACK_COMPARATOR_MODE=fallback` forces the fallback.
`EB_STACK_COMPARATOR_MODE=comparator` requires `comparator` on `PATH`.

The fallback trusts the Lean kernel that built the solution.
Comparator is the stronger check and is used whenever it is installed.
