# Comparator challenges

`formal/ComparatorChallenges/Model.lean` is the shared vocabulary of the fuzz-input challenges.
`ScheduleRetryModel.lean`, `LockReopenModel.lean`, `StackProgressModel.lean`, `DepWalkModel.lean`, `FileListModel.lean`, `DirFlushModel.lean` and `SolverChoiceModel.lean` hold the vocabulary of the model each names.
Each challenge module imports its vocabulary and proves each statement independently.
`formal/FuzzInputs.lean`, `formal/ScheduleRetry.lean`, `formal/LockReopen.lean`, `formal/StackProgress.lean`, `formal/DepWalk.lean`, `formal/FileList.lean`, `formal/DirFlush.lean` and `formal/SolverChoice.lean` import the same vocabulary and prove those statements.
[Comparator](https://github.com/leanprover/comparator) checks that both modules state the same theorems and that the solution uses only `propext`, `Quot.sound` and `Classical.choice`.

| Challenge | Theorems |
|---|---|
| `Scratch.lean` | `scratch_gate_stays_inside`, `scratch_gate_refuses_nul`, `scratch_gate_refuses_absolute`, `scratch_gate_refuses_leaving_link` |
| `FuzzStep.lean` | `fuzz_limit_is_bounded`, `corpus_then_empty_replayed` |
| `Codecs.lean` | `percent_escape_is_hex`, `pep508_keeps_pin_after_extras`, `pep508_extra_is_marker_name`, `long_digits_stay_numeric`, `remote_patch_name_is_segment`, `spack_double_equals_is_exact`, `wide_components_saturate`, `series_ceiling_open_at_u64_max`, `open_series_stays_below_earlier_successor`, `family_split_needs_boundary` |
| `Paths.lean` | `recorded_osv_stays_inside`, `patch_level_probe_stays_inside`, `dot_component_is_one_strip_level` |
| `ScheduleRetry.lean` | `failed_task_returns_to_ready`, `done_task_is_refused`, `held_task_is_refused`, `open_task_is_refused`, `unknown_task_is_refused`, `retry_counts_the_return`, `refused_retry_keeps_the_count`, `failed_membership_returns`, `unknown_and_failed_is_refused`, `done_and_held_stays_done`, `held_and_failed_stays_held`, `retry_count_saturates` |
| `LockReopen.lean` | `empty_path_reopen_keeps_inode`, `proc_reopen_keeps_inode`, `path_reopen_drops_inode`, `exclusive_create_keeps_requested_mode`, `record_lock_refuses_fifo`, `record_lock_keeps_regular` |
| `StackProgress.lean` | `each_task_has_one_status`, `counts_sum_to_the_total`, `blocked_is_the_closure_of_failed`, `ready_matches_next`, `overlapping_maps_take_one_status`, `another_plan_is_refused` |
| `DepWalk.lean` | `unknown_dir_descends`, `unknown_file_is_kept`, `unknown_symlink_is_skipped`, `unknown_other_is_skipped`, `symlink_is_not_followed`, `known_dir_ignores_stated`, `known_file_ignores_stated`, `unknown_needs_stat`, `known_needs_no_stat`, `visit_admits_last`, `visit_refuses_at_cap` |
| `FileList.lean` | `unknown_dir_is_descended`, `unknown_file_is_recorded`, `unknown_symlink_dir_inside_is_descended`, `unknown_other_is_recorded`, `unknown_escaping_symlink_is_skipped`, `known_listing_needs_no_lstat`, `symlink_dir_inside_is_descended`, `escaping_symlink_is_skipped`, `symlink_file_inside_is_recorded` |
| `DirFlush.lean` | `dir_flush_keeps_directory`, `dir_flush_refuses_fifo`, `dir_flush_refuses_regular`, `lock_write_keeps_regular`, `lock_write_refuses_fifo` |
| `SolverChoice.lean` | `musl_selects_microlp`, `other_selects_highs`, `musl_links_microlp`, `other_links_highs`, `name_is_linked`, `targets_choose_different_solvers` |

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
