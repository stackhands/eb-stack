`eb-stack stack progress --plan-dir DIR` reports each task of `schedule.json` as done, running, failed, ready, waiting or blocked.
Each line carries the worker, the retries and the recorded seconds.
The command writes nothing and refuses a `schedule-state.json` of another plan.
`eb_stack_progress` is the same report over MCP.
`formal/StackProgress.lean` and `formal/StackProgress.tla` check `RunState.progress` in `src/schedule.rs` and `run_stack_progress` in `src/schedule_run.rs`.
`ScheduleRetry` and `LockReopen` now have Comparator challenges.
