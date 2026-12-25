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
  | .unknown => (.returned, { state := .open, retries := slot.retries + 1 })
  | _ => (.refused, slot)

theorem unknown_task_is_refused :
    retry { state := .unknown, retries := 0 } = (.refused, { state := .unknown, retries := 0 }) := by
  decide
