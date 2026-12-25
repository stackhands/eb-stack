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
  | .done => (.returned, { state := .open, retries := slot.retries + 1 })
  | _ => (.refused, slot)

theorem done_task_is_refused :
    retry { state := .done, retries := 0 } = (.refused, { state := .done, retries := 0 }) := by
  decide
