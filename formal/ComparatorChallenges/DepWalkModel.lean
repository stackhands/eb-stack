/-
  Source: src/dep_versions.rs
  Covers: class_of, classify_entry, visit_allowed
-/

inductive Listed where
  | dir
  | file
  | symlink
  | unknown
  deriving DecidableEq, Repr

inductive Class where
  | descend
  | keep
  | skip
  deriving DecidableEq, Repr

def classOf : Listed → Listed → Class
  | .dir, _ => .descend
  | .file, _ => .keep
  | .symlink, _ => .skip
  | .unknown, .dir => .descend
  | .unknown, .file => .keep
  | .unknown, .symlink => .skip
  | .unknown, .unknown => .skip

def needsStat : Listed → Bool
  | .unknown => true
  | _ => false

def maxEntries : Nat := 400000

def visitAllowed (visited : Nat) : Bool :=
  decide (visited < maxEntries)
