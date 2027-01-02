# Formal coverage

## Schedule and solver choice

`formal/SolverChoice.lean` covers `solver_name` in `src/schedule.rs`.
The file also covers the `good_lp` edges in `Cargo.toml`.
A musl build selects and links microlp.
Every other target selects and links HiGHS.
The solver that `solver_name` reports is the solver that the build links.
`formal/Schedule.tla` covers `simulate` in `src/schedule.rs`.
`NeedsComeFirst` requires every needed task to be done first.
`WorkerBound` caps running tasks at the worker count.
`ExclusiveAlone` requires an exclusive task to run alone.
`Stop` is enabled once every task is done.
The config assigns `Needs` with `<- NeedsChain` or `NeedsNone`.
The model checker's config parser rejects the `:>` operator.
The good config keeps every `Ignore*` constant false.
`formal/Schedule-broken.cfg` sets `IgnoreNeeds` true.
The model checker on that config must violate `NeedsComeFirst`.
`formal/Schedule-broken-workers.cfg` sets `IgnoreWorkerBound` true.
The model checker on that config must violate `WorkerBound`.
`formal/Schedule-broken-exclusive.cfg` sets `IgnoreExclusive` true.
The model checker on that config must violate `ExclusiveAlone`.
Each file in `formal/broken/` keeps one theorem.
The broken file changes the definition that theorem talks about.
`lean` on the broken file must fail.
`formal/ComparatorChallenges/SolverChoiceModel.lean` contains the definitions that `formal/SolverChoice.lean` imports, and `formal/ComparatorChallenges/SolverChoice.lean` states the same six theorems with separate proofs as a Comparator challenge.
`cd formal && lake build SolverChoice` must succeed.
Run the Temporal Logic of Actions checker from the repository root.

```sh
java -cp tla2tools.jar tlc2.TLC -noGenerateSpecTE \
  -config formal/Schedule.cfg formal/Schedule.tla
```

`tests/formal_checks.rs` runs both checkers when `EB_STACK_FORMAL=1`.
`FORMAL_CHECKER_JAR` names `tla2tools.jar`.
The `formal` job of `.github/workflows/ci_test.yml` runs that test.
`pixi run -e dev formal` runs the Lean 4, Temporal Logic of Actions and Comparator checks.
That task sets `EB_STACK_FORMAL=1` and runs `cargo test --locked --test formal_checks --test comparator -- --nocapture`.
Install `elan` so that `lean` is on `PATH`.
`formal/lean-toolchain` pins `leanprover/lean4:v4.34.1`.
`elan` reads that pin from `formal/`.
The first Lean run needs the network to fetch that pin.
Install `java` for the Temporal Logic of Actions model checker.
From the top of the repository, pass that jar to the formal task:

```sh
FORMAL_CHECKER_JAR=/path/to/tla2tools.jar pixi run -e dev formal
```

## Dependency walk and file list

`formal/DepWalk.lean` covers `class_of`, `classify_entry` and `visit_allowed` in `src/dep_versions.rs`.
`class_of` descends a directory, keeps a regular file, and skips a symbolic link.
An unknown listing uses the `lstat` type.
`classify_entry` calls `lstat` only for an unknown listing.
`visit_allowed` is false once 400000 directory entries have been read.
Entry 400000 is read.
Entry 400001 is refused.
`formal/broken/unknown_dir_descends.lean` skips an unknown listing.
Lean rejects `unknown_dir_descends` on that file.
`formal/broken/unknown_file_is_kept.lean` skips an unknown regular file.
Lean rejects `unknown_file_is_kept` on that file.
`formal/broken/unknown_symlink_is_skipped.lean` descends an unknown symbolic link.
Lean rejects `unknown_symlink_is_skipped` on that file.
`unknown_other_is_skipped` states that `class_of` skips an unknown listing whose `lstat` type is still unknown.
`formal/broken/unknown_other_is_skipped.lean` keeps an unknown listing whose `lstat` type is still unknown.
Lean rejects `unknown_other_is_skipped` on that file.
`formal/broken/symlink_is_not_followed.lean` descends a symbolic link.
Lean rejects `symlink_is_not_followed` on that file.
`formal/broken/known_dir_ignores_stated.lean` lets a known directory take the stated type.
Lean rejects `known_dir_ignores_stated` on that file.
`formal/broken/known_file_ignores_stated.lean` lets a known file take the stated type.
Lean rejects `known_file_ignores_stated` on that file.
`formal/broken/unknown_needs_stat.lean` leaves an unknown listing unstated.
Lean rejects `unknown_needs_stat` on that file.
`formal/broken/known_needs_no_stat.lean` states a known listing.
Lean rejects `known_needs_no_stat` on that file.
`formal/broken/visit_admits_last.lean` refuses entry 400000.
Lean rejects `visit_admits_last` on that file.
`formal/broken/visit_refuses_at_cap.lean` admits entry 400001.
Lean rejects `visit_refuses_at_cap` on that file.
`formal/DepWalk.tla` covers the same functions.
`formal/DepWalk.tla` extends Naturals because `VisitBound` uses the range operator.
`UnknownDirDescended` requires an unknown directory to be descended after a stat.
`UnknownFileKept` requires an unknown regular file to be kept after a stat.
`UnknownSymlinkSkipped` requires an unknown symbolic link to be skipped after a stat.
`UnknownOtherSkipped` requires an unknown listing whose `lstat` type is still unknown to be skipped after a stat.
`SymlinkNotFollowed` requires a symbolic link to be skipped without a stat.
`KnownNoStat` requires a known directory or file to be classified without a stat.
`VisitBound` keeps the entry count inside `0..MaxEntries`.
The model sets `MaxEntries` to 3.
The implementation cap is 400000.
The good config keeps `StatUnknown` true.
The good config sets `FollowSymlink`, `AdmitPast`, `StatKnown`, `SkipUnknownFile`, `FollowUnknownSymlink` and `KeepUnknownOther` false.
The dependency-walk model generates 240 states and finds 160 distinct states at depth 6.
The added invariants leave those steps unchanged.
`formal/DepWalk-broken-unknown.cfg` sets `StatUnknown` false.
The model checker reports a violation of `UnknownDirDescended`.
The counterexample decides `skip` for an unknown listing whose `lstat` type is `dir`, and `statCalled` stays false.
`formal/DepWalk-broken-file.cfg` sets `SkipUnknownFile` true.
The model checker reports a violation of `UnknownFileKept`.
`formal/DepWalk-broken-unknown-symlink.cfg` sets `FollowUnknownSymlink` true.
The model checker reports a violation of `UnknownSymlinkSkipped`.
`formal/DepWalk-broken-other.cfg` sets `KeepUnknownOther` true.
The model checker reports a violation of `UnknownOtherSkipped`.
`formal/DepWalk-broken-symlink.cfg` sets `FollowSymlink` true.
The model checker reports a violation of `SymlinkNotFollowed`.
The counterexample decides `descend` for a symbolic link whose stated type is `dir`, and `statCalled` is true.
`formal/DepWalk-broken-known.cfg` sets `StatKnown` true.
The model checker reports a violation of `KnownNoStat`.
`formal/DepWalk-broken-bound.cfg` sets `AdmitPast` true.
The model checker reports a violation of `VisitBound`.
The counterexample reaches `visited` = 4 with `MaxEntries` = 3.
`formal/ComparatorChallenges/DepWalkModel.lean` contains the definitions of `formal/DepWalk.lean`, and `formal/ComparatorChallenges/DepWalk.lean` states the same 11 theorems with separate proofs as a Comparator challenge.
`cd formal && lake build DepWalk` must succeed.
`formal/FileList.lean` covers `action_of` and `lstat_called` in `src/easyconfig_tree.rs`.
`action_of` descends a directory.
An unknown listing uses the `lstat` type.
An unknown file is recorded.
An unknown symbolic link to a directory inside the roots is descended.
A known directory, file, or symbolic link keeps the listing type.
A symbolic link directory inside the roots is descended.
A symbolic link whose target leaves the roots stays out of the file list.
A symbolic link to a file inside the roots is recorded.
`formal/broken/unknown_dir_is_descended.lean` records an unknown directory as a file.
Lean rejects `unknown_dir_is_descended` on that file.
`formal/broken/unknown_file_is_recorded.lean` descends an unknown file.
Lean rejects `unknown_file_is_recorded` on that file.
`formal/broken/unknown_symlink_dir_inside_is_descended.lean` records that symbolic link.
Lean rejects `unknown_symlink_dir_inside_is_descended` on that file.
`unknown_other_is_recorded` states that an unknown listing whose `lstat` type is still unknown is recorded after `lstat`.
`formal/broken/unknown_other_is_recorded.lean` skips an unknown listing whose `lstat` type is still unknown.
Lean rejects `unknown_other_is_recorded` on that file.
`unknown_escaping_symlink_is_skipped` states that `action_of` skips an unknown symbolic link outside the roots after `lstat`.
`formal/broken/unknown_escaping_symlink_is_skipped.lean` descends an unknown symbolic link directory outside the roots.
Lean rejects `unknown_escaping_symlink_is_skipped` on that file.
`formal/broken/known_listing_needs_no_lstat.lean` calls `lstat` for a known listing.
Lean rejects `known_listing_needs_no_lstat` on that file.
`formal/broken/symlink_dir_inside_is_descended.lean` skips a symbolic link directory inside the roots.
Lean rejects `symlink_dir_inside_is_descended` on that file.
`formal/broken/escaping_symlink_is_skipped.lean` descends a symbolic link directory outside the roots.
Lean rejects `escaping_symlink_is_skipped` on that file.
`formal/broken/symlink_file_inside_is_recorded.lean` descends a symbolic link to a file.
Lean rejects `symlink_file_inside_is_recorded` on that file.
`formal/FileList.tla` covers the same two functions.
`formal/FileList.tla` extends Naturals because `ClassIndex` uses the range operator.
The model decides one directory entry.
The listing class is one of four values, numbered `0..3`.
`files_under` has no visit cap.
The dependency walk cap stays 400000.
`UnknownDirDescended` requires an unknown directory to be descended after `lstat`.
`UnknownFileRecorded` requires an unknown file to be recorded after `lstat`.
`UnknownSymlinkDirInside` requires that inside link to be descended after `lstat`.
`UnknownOtherRecorded` requires an unknown listing whose `lstat` type is still unknown to be recorded after `lstat`.
`UnknownEscapingSymlinkSkipped` requires an unknown symbolic link outside the roots to be skipped after `lstat`.
`KnownNeedsNoStat` requires a known listing to skip `lstat`.
`SymlinkDirInside` requires a symbolic link directory inside the roots to be descended.
`EscapingSymlinkSkipped` requires a symbolic link outside the roots to be skipped.
`SymlinkFileInside` requires a symbolic link to a file inside the roots to be recorded.
The good config sets every broken constant false.
That run generated 192 states and found 128 distinct states.
The depth of the search is 2.
`formal/FileList-broken-unknown.cfg` sets `RecordUnknownDir` true.
The model checker reports a violation of `UnknownDirDescended`.
The counterexample records an unknown listing whose `lstat` type is `dir`, and `statCalled` stays false.
`formal/FileList-broken-file.cfg` sets `DescendUnknownFile` true.
The model checker reports a violation of `UnknownFileRecorded`.
The counterexample descends an unknown listing whose `lstat` type is `file`.
`formal/FileList-broken-symlink.cfg` sets `SkipUnknownSymlink` true.
The model checker reports a violation of `UnknownSymlinkDirInside`.
The counterexample records an unknown symbolic link to a directory inside the roots.
`formal/FileList-broken-other.cfg` sets `SkipUnknownOther` true.
The model checker reports a violation of `UnknownOtherRecorded`.
`formal/FileList-broken-unknown-outside.cfg` sets `FollowUnknownOutside` true.
The model checker reports a violation of `UnknownEscapingSymlinkSkipped`.
`formal/FileList-broken-stat.cfg` sets `StatKnown` true.
The model checker reports a violation of `KnownNeedsNoStat`.
The counterexample sets `statCalled` for a known directory.
`formal/FileList-broken-inside.cfg` sets `SkipInside` true.
The model checker reports a violation of `SymlinkDirInside`.
The counterexample skips a symbolic link directory inside the roots.
`formal/FileList-broken-outside.cfg` sets `FollowOutside` true.
The model checker reports a violation of `EscapingSymlinkSkipped`.
The counterexample descends a symbolic link directory outside the roots.
`formal/FileList-broken-linkfile.cfg` sets `DescendSymlinkFile` true.
The model checker reports a violation of `SymlinkFileInside`.
The counterexample descends a symbolic link to a file inside the roots.
`formal/ComparatorChallenges/FileListModel.lean` contains the definitions of `formal/FileList.lean`, and `formal/ComparatorChallenges/FileList.lean` states the same 9 theorems with separate proofs as a Comparator challenge.
`cd formal && lake build FileList` must succeed.
`formal/lean-toolchain` pins `leanprover/lean4:v4.34.1`.
`elan` reads that file when the working directory is `formal/`.
`tests/formal_checks.rs` runs the schedule, solver, dependency-walk, file-list, directory-flush, lock-reopen, retry, fuzz-input and progress checks.
`tests/comparator.rs` runs the Comparator checks of the fuzz-input, retry, lock-reopen, progress, dependency-walk, file-list, directory-flush and solver theorems.

## Directory flush and campaign lock

`formal/DirFlush.lean` covers `sync_directory` in `src/ledger.rs`, `fsync_dir` in `src/ledger_maintenance.rs`, `open_lock_file` in `src/campaign.rs`, `open_lock` in `src/inode_budget.rs` and `open_lock` in `src/schedule_run.rs`.
`sync_directory` and `fsync_dir` open a directory with `O_DIRECTORY` and `O_NONBLOCK`.
A FIFO at that name is refused.
A regular file at that name is refused.
`open_lock_file` in `src/campaign.rs`, `open_lock` in `src/inode_budget.rs` and `open_lock` in `src/schedule_run.rs` classify an existing lock with `O_PATH` on Linux.
Only a regular file is taken as a lock, and that check happens before the access-mode open.
`formal/DirFlush.tla` covers the order of those opens.
`formal/DirFlush.cfg` generates 9 states, finds 6 distinct states and reaches depth 2.
`formal/DirFlush-broken-dir.cfg` violates `DirectoryIsFlushed`.
`formal/DirFlush-broken-fifo.cfg` violates `FifoFlushReturns`.
`formal/DirFlush-broken-regular.cfg` violates `RegularFlushIsRefused`.
`formal/DirFlush-broken-lock-regular.cfg` violates `RegularLockIsTaken`.
`formal/DirFlush-broken-lock-fifo.cfg` violates `FifoLockReturns`.
`formal/ComparatorChallenges/DirFlushModel.lean` contains the definitions that `formal/DirFlush.lean` imports, and `formal/ComparatorChallenges/DirFlush.lean` states the same five theorems with separate proofs as a Comparator challenge.
`cd formal && lake build DirFlush` must succeed.

## Lock reopen

`formal/LockReopen.lean` covers `open_classified_regular` in `src/classified_open.rs`.
`open_lock_file` in `src/campaign.rs`, `open_lock` in `src/inode_budget.rs` and `open_lock` in `src/schedule_run.rs` call it.
`open_record_lock` and `tile_writer_lock` in `src/ledger.rs` call it too.
An existing path is classified with `O_PATH` before the access-mode open.
The access-mode open uses `O_EMPTYPATH` on that descriptor.
`/proc/self/fd` is the fallback when `O_EMPTYPATH` is refused.
The inode reopen stays on the open descriptor.
An absent lock is created with `O_CREAT` and `O_EXCL` at the requested mode.
`open_record_lock` classifies a FIFO before the access-mode open.
`formal/LockReopen.tla` covers that order.
`formal/LockReopen.cfg` generates 11 states, finds 8 distinct states and reaches depth 3.
`formal/LockReopen-broken-fifo.cfg` violates `FifoIsRefused`.
`formal/LockReopen-broken-path.cfg` violates `RegularIsTaken`.
`formal/LockReopen-broken-proc.cfg` violates `RegularIsTaken`.
`formal/LockReopen-broken-mode.cfg` violates `AbsentUsesRequestedMode`.
`formal/LockReopen-broken-record.cfg` violates `RecordFollowsClassify`.
`formal/ComparatorChallenges/LockReopenModel.lean` holds the definitions, and `formal/ComparatorChallenges/LockReopen.lean` states and proves the six theorems as a Comparator challenge.
`cd formal && lake build LockReopen` must succeed.

## Schedule retry

`formal/ScheduleRetry.lean` covers `RunState.retry` in `src/schedule.rs`.
A failed task returns to the open state and adds one to its retry count.
A done, held, open, or unknown task is refused.
A refused retry leaves the task and its retry count as they were.
The plan check comes before the done map, the held map, and the failed map.
A task outside the plan is refused even when the failed map contains it.
A task in the done map, the held map, and the failed map stays in each map and keeps its count.
A task that is held and failed, and is not done, stays held and failed.
A returned count stops at 4294967295.
`formal/broken/failed_task_returns_to_ready.lean` refuses a failed task.
Lean rejects `failed_task_returns_to_ready` on that file.
`formal/broken/done_task_is_refused.lean` returns a done task.
Lean rejects `done_task_is_refused` on that file.
`formal/broken/held_task_is_refused.lean` returns a held task.
Lean rejects `held_task_is_refused` on that file.
`formal/broken/open_task_is_refused.lean` returns an open task.
Lean rejects `open_task_is_refused` on that file.
`formal/broken/unknown_task_is_refused.lean` returns an unknown task.
Lean rejects `unknown_task_is_refused` on that file.
`formal/broken/retry_counts_the_return.lean` returns a failed task without counting it.
Lean rejects `retry_counts_the_return` on that file.
`formal/broken/refused_retry_keeps_the_count.lean` counts a refused retry.
Lean rejects `refused_retry_keeps_the_count` on that file.
`formal/broken/failed_membership_returns.lean` refuses a task that is only failed.
Lean rejects `failed_membership_returns` on that file.
`formal/broken/unknown_and_failed_is_refused.lean` returns a task that is not in the plan.
Lean rejects `unknown_and_failed_is_refused` on that file.
`formal/broken/done_and_held_stays_done.lean` treats a done task that is also held as held.
Lean rejects `done_and_held_stays_done` on that file.
`formal/broken/held_and_failed_stays_held.lean` returns a held task that is also failed.
Lean rejects `held_and_failed_stays_held` on that file.
`formal/broken/retry_count_saturates.lean` adds one past 4294967295.
Lean rejects `retry_count_saturates` on that file.
`formal/ScheduleRetry.tla` covers `RunState.retry` in `src/schedule.rs` and the retry step of `run_stack_next` and `run_stack_fill` in `src/schedule_run.rs`.
The model hands out two tasks.
It ends those tasks and retries them.
Task 2 needs task 1.
Task 3 is not in the plan.
`MaxRetries` is 2 so the checked state space stays finite.
The implementation has no cap of 2.
`RunState.retry` stores the count in a `u32` and uses a saturating add.
The Lean count uses that saturating add and stops at 4294967295.
The model gives each task one label.
`RunState` keeps `done`, `running`, and `failed` as separate maps, so one task can sit in two of them.
A task in `done` is refused before a task in `running`, and a task in `running` is refused before a task in `failed`.
The Rust tests `retry_leaves_a_succeeded_task_done` and `retry_refuses_a_failed_task_that_is_still_held` in `src/schedule.rs` cover a task that is in two maps.
`done_and_held_stays_done` and `held_and_failed_stays_held` in `formal/ScheduleRetry.lean` cover the same overlap.
A call carries at most one report and two retries, so the checked calls stay finite.
The call writes the state only when the report is accepted and every retry is accepted.
`after` and `afterCount` are the state and the retry count that `Retry` leaves.
`RefusedCallKeepsState` requires a refused call to leave the state and the retry counts unchanged.
`FailedSameCallReturns` requires one retry of a held task, after that same call reports it failed, to return the task to open and add one to its count.
`FailedRetryIsReady` requires a failed task to return to the open state.
`DoneRetryIsRefused` requires a done task to stay done.
`HeldRetryIsRefused` requires a held task to stay held.
`OpenRetryIsRefused` requires an open task to stay open.
`UnknownRetryIsRefused` requires an unknown task to be refused.
`RetryIsCounted` requires a returned task to add one to its retry count.
`RefusedRetryKeepsCount` requires a refused retry to leave the task and its retry count as they were.
`NeedsComeFirst` requires task 2 to stay unstarted until task 1 is done.
The good config sets every broken constant false.
That run generated 193489 states and found 3014 distinct states.
The depth of the search is 14.
`formal/ScheduleRetry-broken-failed.cfg` sets `RefuseFailed` true.
The model checker reports a violation of `FailedRetryIsReady`.
The counterexample ends task 1 as failed and then refuses the retry, so the task stays failed.
`formal/ScheduleRetry-broken-done.cfg` sets `RetryDone` true.
The model checker reports a violation of `DoneRetryIsRefused`.
The counterexample ends task 1 as done and then returns it to open.
`formal/ScheduleRetry-broken-held.cfg` sets `RetryHeld` true.
The model checker reports a violation of `HeldRetryIsRefused`.
The counterexample hands task 1 out and then returns that held task to open.
`formal/ScheduleRetry-broken-open.cfg` sets `RetryOpen` true.
The model checker reports a violation of `OpenRetryIsRefused`.
The counterexample retries an open task and records the outcome as returned.
`formal/ScheduleRetry-broken-unknown.cfg` sets `RetryUnknown` true.
The model checker reports a violation of `UnknownRetryIsRefused`.
The counterexample retries task 3, which is not in the plan, and records the outcome as returned.
`formal/ScheduleRetry-broken-count.cfg` sets `ForgetCount` true.
The model checker reports a violation of `RetryIsCounted`.
The counterexample returns a failed task to open and leaves its retry count at 0.
`formal/ScheduleRetry-broken-refused-count.cfg` sets `CountRefusal` true.
The model checker reports a violation of `RefusedRetryKeepsCount`.
The counterexample refuses a retry of an open task and adds one to its retry count.
`formal/ScheduleRetry-broken-needs.cfg` sets `IgnoreNeeds` true.
The model checker reports a violation of `NeedsComeFirst`.
The counterexample starts task 2 while task 1 is still open.
`formal/ScheduleRetry-broken-mark-done.cfg` sets `MarkDone` true.
The model checker reports a violation of `FailedRetryIsReady`.
The counterexample returns a failed task and leaves that task done.
`formal/ScheduleRetry-broken-free-held.cfg` sets `FreeHeld` true.
The model checker reports a violation of `HeldRetryIsRefused`.
The counterexample refuses a retry of a held task and leaves that task open.
`formal/ScheduleRetry-broken-partial.cfg` sets `CommitPartial` true.
The model checker reports a violation of `RefusedCallKeepsState`.
The counterexample reports task 1 failed and retries that task twice.
The call is refused, and task 1 is left open with retry count 1.
`formal/ScheduleRetry-broken-write.cfg` sets `WriteOnRefuse` true.
The model checker reports a violation of `RefusedCallKeepsState`.
The counterexample reports task 1 done and retries that task.
The call is refused, and task 1 is left done.
`formal/ScheduleRetry-broken-same-call.cfg` sets `DropSameCall` true.
The model checker reports a violation of `FailedSameCallReturns`.
The counterexample reports task 1 failed and retries that task.
The call is recorded as returned, and task 1 is left failed with retry count 0.
`formal/ComparatorChallenges/ScheduleRetryModel.lean` holds the definitions, and `formal/ComparatorChallenges/ScheduleRetry.lean` states and proves the 12 theorems as a Comparator challenge.
`cd formal && lake build ScheduleRetry` must succeed.
`elan` reads `formal/lean-toolchain`, which pins `leanprover/lean4:v4.34.1`, and the first Lean run needs the network.
`FORMAL_CHECKER_JAR=/path/to/tla2tools.jar pixi run -e dev formal` runs `java` on the Temporal Logic of Actions model.

## Fuzz inputs

`formal/FuzzInputs.lean` covers `stays_inside`, `Scratch::resolve`, `Scratch::write`, `fuzz_limit` and `inputs` in `src/fuzz_harness.rs`.
The file also covers `percent_decode` and `recorded_file` in `src/osv.rs`, `without_extras` and `marker_names_extra` in `src/pypi.rs`, `tokenize`, `numeric_components`, `series_ceiling` and `below_next_series` in `src/version.rs`, `llvm_family_version_rest` in `src/easystack.rs`, `remote_patch_filename` and `canonical_spack_version_constraint` in `src/manifest.rs`, and `guess_patch_level` in `src/patch_apply.rs`.
`formal/ComparatorChallenges/` states the same theorems as Comparator challenges.
`formal/FuzzInputs.tla` covers the same behaviour.
Each file in `formal/broken/` for these theorems changes the model and keeps the theorem.
Each `formal/FuzzInputs-broken-*.cfg` breaks one invariant of `formal/FuzzInputs.tla`.
The model checker on `formal/FuzzInputs.cfg` generated 294912 states and found 221184 distinct states.
The depth of that search is 3.
Each of the 18 broken configs violates its invariant.
`cd formal && lake build FuzzInputs` must succeed.

## Open series

`formal/FuzzInputs.lean` states `open_series_stays_below_earlier_successor` for `below_next_series` in `src/version.rs`.
`formal/broken/open_series_stays_below_earlier_successor.lean` rejects that theorem.
`formal/OpenSeries.tla` covers the same bound.
The model checker on `formal/OpenSeries.cfg` generated 36 states and found 24 distinct states.
`formal/OpenSeries-broken-type.cfg` violates `TypeOK`.
`formal/OpenSeries-broken-earlier.cfg` violates `OpenSeriesBelowEarlier`.
`formal/OpenSeries-broken-inside.cfg` violates `OpenSeriesKeepsInside`.

## Patch strip level

`formal/FuzzInputs.lean` states `dot_component_is_one_strip_level` for `guess_patch_level` in `src/patch_apply.rs`.
A `.` component is one strip level.
A leading `.` is level 0 when the rest names the file, and otherwise shifts the strip level of the rest by one.
A `..` component gives no level.
`formal/broken/dot_component_is_one_strip_level.lean` skips every path with a `.` component and rejects that theorem.
`formal/PatchStrip.tla` covers the same strip level.
`TypeOK`, `DotResolvesHere`, `DotCountsAsStrip` and `ClimbRefused` are the invariants.
`DotCountsAsStrip` gives level 0 when a leading `.` names the file, and otherwise one plus the least strip level of the rest.
`DotResolvesHere` gives level 0 when a decided path has no `..` component and names the file.
The model checker on `formal/PatchStrip.cfg` generated 162 states and found 108 distinct states from 54 initial states.
The depth of that search is 2.
`formal/PatchStrip-broken-type.cfg` violates `TypeOK`.
`formal/PatchStrip-broken-dot.cfg` violates `DotCountsAsStrip`.
`formal/PatchStrip-broken-resolve.cfg` violates `DotResolvesHere`.
`formal/PatchStrip-broken-climb.cfg` violates `ClimbRefused`.
`a_dot_component_counts_as_one_strip_level` in `src/patch_apply.rs` replays the cases of that theorem.

## Stack progress

`formal/StackProgress.lean` covers `RunState.progress` and `RunState.frontier` in `src/schedule.rs` and `run_stack_progress` in `src/schedule_run.rs`.
`each_task_has_one_status` gives each task one status and the report one entry per task.
`counts_sum_to_the_total` adds the six status counts to the number of tasks.
`blocked_is_the_closure_of_failed` blocks every open task behind a failed task, directly or through other tasks, and stops at a done task.
`ready_matches_next` marks a task ready exactly when `stack next` may hand it out.
`overlapping_maps_take_one_status` reports done before running, and running before failed.
`another_plan_is_refused` refuses a state whose `graph_sha256` differs from that of `schedule.json`.
`formal/ComparatorChallenges/StackProgressModel.lean` holds the definitions, and `formal/ComparatorChallenges/StackProgress.lean` states and proves the six theorems as a Comparator challenge.
`cd formal && lake build StackProgress` must succeed.
`formal/StackProgress.tla` covers the same report on a chain of three tasks.
The model checker on `formal/StackProgress.cfg` generated 768 states and found 512 distinct states from 256 initial states.
The depth of that search is 2.
`formal/StackProgress-broken-type.cfg` violates `TypeOK`.
`formal/StackProgress-broken-one.cfg` violates `OneStatusEach`.
`formal/StackProgress-broken-sum.cfg` violates `CountsSumToTotal`.
`formal/StackProgress-broken-closure.cfg` violates `BlockedIsClosure`.
`formal/StackProgress-broken-ready.cfg` violates `ReadyMatchesNext`.
`formal/StackProgress-broken-plan.cfg` violates `OtherPlanRefused`.
`formal/StackProgress-broken-write.cfg` violates `WritesNothing`.
The `progress` target in `src/fuzz_harness.rs` replays the same checks on generated graphs.
