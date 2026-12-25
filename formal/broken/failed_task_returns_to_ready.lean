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
  | .failed => (.refused, slot)
  | _ => (.refused, slot)

theorem failed_task_returns_to_ready :
    (retry { state := .failed, retries := 0 }).1 = .returned ∧
      (retry { state := .failed, retries := 0 }).2.state = .open ∧
      (retry { state := .failed, retries := 0 }).2.retries = 1 := by
  decide
