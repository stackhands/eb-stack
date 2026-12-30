inductive Status where
  | done
  | running
  | failed
  | ready
  | waiting
  | blocked
  deriving DecidableEq, Repr

structure Maps where
  done : Bool
  running : Bool
  failed : Bool
  deriving DecidableEq, Repr

def isOpen (m : Maps) : Bool :=
  !m.done && !m.running && !m.failed

def stops (need : Maps) (needBlocked : Bool) : Bool :=
  need.failed

def blockedBy (m need : Maps) (needBlocked : Bool) : Bool :=
  !m.done && stops need needBlocked

def nextReady (m need : Maps) (blocked exclusiveHeld : Bool) : Bool :=
  isOpen m && !blocked && need.done && !exclusiveHeld

def status (m need : Maps) (needBlocked exclusiveHeld : Bool) : Status :=
  if m.done then .done
  else if m.running then .running
  else if m.failed then .failed
  else if blockedBy m need needBlocked then .blocked
  else if nextReady m need (blockedBy m need needBlocked) exclusiveHeld then .ready
  else .waiting

def statuses : List Status :=
  [.done, .running, .failed, .ready, .waiting, .blocked]

def count (s : Status) (xs : List Status) : Nat :=
  (xs.filter (fun x => x == s)).length

def counted (xs : List Status) : Nat :=
  statuses.foldl (fun n s => n + count s xs) 0

def chain (a b c : Maps) (exclusiveHeld : Bool) : List Status :=
  let root : Maps := ⟨true, false, false⟩
  let blockedA := false
  let blockedB := blockedBy b a blockedA
  [status a root false exclusiveHeld, status b a blockedA exclusiveHeld,
    status c b blockedB exclusiveHeld]

def accepts (graph state : Nat) : Bool :=
  graph == state

def report (graph state : Nat) (a b c : Maps) : Option (List Status) :=
  if accepts graph state then some (chain a b c false) else none

def openMaps : Maps := ⟨false, false, false⟩
def doneMaps : Maps := ⟨true, false, false⟩
def runningMaps : Maps := ⟨false, true, false⟩
def failedMaps : Maps := ⟨false, false, true⟩

theorem blocked_is_the_closure_of_failed (r f x : Bool) :
    chain failedMaps openMaps openMaps x = [.failed, .blocked, .blocked] ∧
      (chain failedMaps ⟨false, r, f⟩ openMaps x).getLast? = some .blocked ∧
      (chain failedMaps doneMaps openMaps false).getLast? = some .ready := by
  cases r <;> cases f <;> cases x <;> decide
