`eb-stack stack next --retry ID` and `eb-stack stack fill --retry ID` return a failed schedule task to the ready set.
The option is repeatable.
A retry of a task that is done, held, open, or unknown is refused.
A refused retry leaves `schedule-state.json` unchanged.
`retries` in `schedule-state.json` counts how many times each task was returned.
`formal/ScheduleRetry.lean` and `formal/ScheduleRetry.tla` check `retry` in `src/schedule.rs`.
