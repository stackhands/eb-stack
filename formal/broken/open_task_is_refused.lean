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
  | .open => (.returned, { state := .open, retries := slot.retries + 1 })
  | _ => (.refused, slot)

theorem open_task_is_refused :
    retry { state := .open, retries := 0 } = (.refused, { state := .open, retries := 0 }) := by
  decide
