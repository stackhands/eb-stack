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
  | .failed => (.returned, { state := .open, retries := slot.retries })
  | _ => (.refused, slot)

theorem retry_counts_the_return :
    (retry { state := .failed, retries := 1 }).2.retries = 2 := by
  decide
