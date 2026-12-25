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

def retryLimit : Nat := 4294967295

def saturatingAdd (n : Nat) : Nat :=
  if n ≥ retryLimit then retryLimit else n + 1

def classify (m : Flags) : Decision :=
  if m.failed then .returned
  else if not m.known then .unknown
  else if m.done then .done
  else if m.held then .held
  else .open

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

theorem unknown_and_failed_is_refused :
    classify { known := false, done := false, held := false, failed := true, retries := 1 } = .unknown ∧
      retryFlags { known := false, done := false, held := false, failed := true, retries := 1 } =
        (.refused, { known := false, done := false, held := false, failed := true, retries := 1 }) := by
  decide
