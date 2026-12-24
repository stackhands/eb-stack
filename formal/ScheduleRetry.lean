/-
  Data invariants for RunState.retry in src/schedule.rs.
  The plan check comes first.
  done, running, and failed are separate maps, so one task can sit in more than one.
  The retry count uses the saturating add of a u32.
-/

inductive TaskState where
  | unknown
  | open
  | held
  | done
  | failed
  deriving DecidableEq, Repr

inductive Outcome where
  | returned
  | refused
  deriving DecidableEq, Repr

inductive Decision where
  | returned
  | unknown
  | done
  | held
  | open
  deriving DecidableEq, Repr

structure Slot where
  state : TaskState
  retries : Nat
  deriving DecidableEq, Repr

structure Flags where
  known : Bool
  done : Bool
  held : Bool
  failed : Bool
  retries : Nat
  deriving DecidableEq, Repr

/-- `u32::MAX`. `RunState.retry` uses `u32::saturating_add`. -/
def retryLimit : Nat := 4294967295

def saturatingAdd (n : Nat) : Nat :=
  if n ≥ retryLimit then retryLimit else n + 1

def classify (m : Flags) : Decision :=
  if not m.known then .unknown
  else if m.done then .done
  else if m.held then .held
  else if not m.failed then .open
  else .returned

def retryFlags (m : Flags) : Outcome × Flags :=
  match classify m with
  | .returned => (.returned, { m with failed := false, retries := saturatingAdd m.retries })
  | _ => (.refused, m)

def retry (slot : Slot) : Outcome × Slot :=
  let membership : Flags := {
    known := slot.state ≠ .unknown
    done := slot.state = .done
    held := slot.state = .held
    failed := slot.state = .failed
    retries := slot.retries
  }
  let (outcome, next) := retryFlags membership
  (outcome, {
    state := if outcome = .returned then .open else slot.state
    retries := next.retries
  })

theorem failed_task_returns_to_ready :
    (retry { state := .failed, retries := 0 }).1 = .returned ∧
      (retry { state := .failed, retries := 0 }).2.state = .open ∧
      (retry { state := .failed, retries := 0 }).2.retries = 1 := by
  decide

theorem done_task_is_refused :
    retry { state := .done, retries := 0 } = (.refused, { state := .done, retries := 0 }) := by
  decide

theorem held_task_is_refused :
    retry { state := .held, retries := 0 } = (.refused, { state := .held, retries := 0 }) := by
  decide

theorem open_task_is_refused :
    retry { state := .open, retries := 0 } = (.refused, { state := .open, retries := 0 }) := by
  decide

theorem unknown_task_is_refused :
    retry { state := .unknown, retries := 0 } = (.refused, { state := .unknown, retries := 0 }) := by
  decide

theorem retry_counts_the_return :
    (retry { state := .failed, retries := 1 }).2.retries = 2 := by
  decide

theorem refused_retry_keeps_the_count :
    (retry { state := .done, retries := 1 }).2.retries = 1 ∧
      (retry { state := .held, retries := 1 }).2.retries = 1 ∧
      (retry { state := .open, retries := 1 }).2.retries = 1 ∧
      (retry { state := .unknown, retries := 1 }).2.retries = 1 := by
  decide

theorem failed_membership_returns :
    classify { known := true, done := false, held := false, failed := true, retries := 0 } = .returned ∧
      retryFlags { known := true, done := false, held := false, failed := true, retries := 0 } =
        (.returned, { known := true, done := false, held := false, failed := false, retries := 1 }) := by
  decide

theorem unknown_and_failed_is_refused :
    classify { known := false, done := false, held := false, failed := true, retries := 1 } = .unknown ∧
      retryFlags { known := false, done := false, held := false, failed := true, retries := 1 } =
        (.refused, { known := false, done := false, held := false, failed := true, retries := 1 }) := by
  decide

theorem done_and_held_stays_done :
    classify { known := true, done := true, held := true, failed := true, retries := 4 } = .done ∧
      retryFlags { known := true, done := true, held := true, failed := true, retries := 4 } =
        (.refused, { known := true, done := true, held := true, failed := true, retries := 4 }) := by
  decide

theorem held_and_failed_stays_held :
    classify { known := true, done := false, held := true, failed := true, retries := 4 } = .held ∧
      retryFlags { known := true, done := false, held := true, failed := true, retries := 4 } =
        (.refused, { known := true, done := false, held := true, failed := true, retries := 4 }) := by
  decide

theorem retry_count_saturates :
    (retry { state := .failed, retries := retryLimit }).1 = .returned ∧
      (retry { state := .failed, retries := retryLimit }).2.state = .open ∧
      (retry { state := .failed, retries := retryLimit }).2.retries = retryLimit := by
  decide
