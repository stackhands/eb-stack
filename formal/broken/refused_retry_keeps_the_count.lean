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

structure Slot where
  state : TaskState
  retries : Nat
  deriving DecidableEq, Repr

def retry (slot : Slot) : Outcome × Slot :=
  match slot.state with
  | .failed => (.returned, { state := .open, retries := slot.retries + 1 })
  | _ => (.refused, { state := slot.state, retries := slot.retries + 1 })

theorem refused_retry_keeps_the_count :
    (retry { state := .done, retries := 1 }).2.retries = 1 ∧
      (retry { state := .held, retries := 1 }).2.retries = 1 ∧
      (retry { state := .open, retries := 1 }).2.retries = 1 ∧
      (retry { state := .unknown, retries := 1 }).2.retries = 1 := by
  decide
