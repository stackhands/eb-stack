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
  | .held => (.returned, { state := .open, retries := slot.retries + 1 })
  | _ => (.refused, slot)

theorem held_task_is_refused :
    retry { state := .held, retries := 0 } = (.refused, { state := .held, retries := 0 }) := by
  decide
