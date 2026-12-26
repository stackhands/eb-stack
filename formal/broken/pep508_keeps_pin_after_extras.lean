inductive Part where
  | down
  | up
  | here
  | linkIn
  | linkOut
  deriving DecidableEq, Repr

structure Req where
  nul : Bool
  absolute : Bool
  parts : List Part
  deriving DecidableEq, Repr

def walk (refuseLink : Bool) (depth : Nat) : List Part → Option Nat
  | [] => some depth
  | .down :: rest => walk refuseLink (depth + 1) rest
  | .here :: rest => walk refuseLink depth rest
  | .linkIn :: rest => walk refuseLink (depth + 1) rest
  | .linkOut :: rest => if refuseLink then none else walk refuseLink (depth + 1) rest
  | .up :: rest => if depth = 0 then none else walk refuseLink (depth - 1) rest

def gate (refuseLink : Bool) (r : Req) : Bool :=
  !r.nul && !r.absolute && (walk refuseLink 0 r.parts).isSome

def escapes (depth : Nat) : List Part → Bool
  | [] => false
  | .down :: rest => escapes (depth + 1) rest
  | .here :: rest => escapes depth rest
  | .linkIn :: rest => escapes (depth + 1) rest
  | .linkOut :: _ => true
  | .up :: rest => depth == 0 || escapes (depth - 1) rest

def leaves (r : Req) : Bool :=
  r.nul || r.absolute || escapes 0 r.parts

def hasLeavingLink (parts : List Part) : Bool :=
  parts.any (fun p => p == .linkOut)

def defaultLimit : Nat := 256
def maxLimit : Nat := 1000000

def fuzzLimit (requested : Option Nat) : Nat :=
  match requested with
  | some n => if 1 ≤ n ∧ n ≤ maxLimit then n else defaultLimit
  | none => defaultLimit

def replayInputs (corpus : List Nat) (mutations : List Nat) : List Nat :=
  corpus ++ [0] ++ mutations

inductive Digit where
  | hex
  | plus
  | other
  deriving DecidableEq, Repr

def percentEscape (a b : Digit) : Bool :=
  a == .hex && b == .hex

def recordedFile (r : Req) : Bool :=
  gate true r

structure Spec where
  name : Nat
  extras : Bool
  pin : Option Nat
  deriving DecidableEq, Repr

def withoutExtras (s : Spec) : Spec :=
  { s with extras := false, pin := if s.extras then none else s.pin }

inductive Token where
  | extra
  | quotedExtra
  | longer
  deriving DecidableEq, Repr

def markerNamesExtra (tokens : List Token) : Bool :=
  tokens.any (fun t => t == .extra)

inductive Run where
  | small
  | wide
  deriving DecidableEq, Repr

def tokenize (r : Run) : Option Nat :=
  match r with
  | .small => some 1
  | .wide => some 18446744073709551615

inductive Name where
  | file
  | dot
  | dotdot
  | slash
  deriving DecidableEq, Repr

def remotePatchName (n : Name) : Bool :=
  n == .file

inductive Pin where
  | eq
  | eqeq
  deriving DecidableEq, Repr

def spackEquals (p : Pin) : Nat :=
  match p with
  | .eq => 2
  | .eqeq => 2

def probeLevel (r : Req) : Bool :=
  gate true r

theorem pep508_keeps_pin_after_extras (name : Fin 2) (extras : Bool) (pin : Option (Fin 2)) :
    (withoutExtras ⟨name.val, extras, pin.map Fin.val⟩).pin = pin.map Fin.val ∧
    (withoutExtras ⟨name.val, extras, pin.map Fin.val⟩).extras = false := by
  cases name <;> cases extras <;> cases pin <;> decide +revert
