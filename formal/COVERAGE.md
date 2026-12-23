# Formal coverage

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
`cd formal && lean SolverChoice.lean` must succeed.
Run the Temporal Logic of Actions checker from the repository root.

```sh
java -cp tla2tools.jar tlc2.TLC -noGenerateSpecTE \
  -config formal/Schedule.cfg formal/Schedule.tla
```

`tests/formal_checks.rs` runs both checkers when `EB_STACK_FORMAL=1`.
`FORMAL_CHECKER_JAR` names `tla2tools.jar`.
The `formal` job of `.github/workflows/ci_test.yml` runs that test.
`pixi run -e dev formal` runs the same test.
