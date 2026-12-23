/-
  Data invariants for class_of, classify_entry and visit_allowed in src/dep_versions.rs.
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

theorem unknown_dir_descends :
    classOf .unknown .dir = .descend := by
  decide

theorem unknown_file_is_kept :
    classOf .unknown .file = .keep := by
  decide

theorem unknown_symlink_is_skipped :
    classOf .unknown .symlink = .skip := by
  decide

theorem unknown_other_is_skipped :
    classOf .unknown .unknown = .skip := by
  decide

theorem symlink_is_not_followed (stated : Listed) :
    classOf .symlink stated = .skip := by
  cases stated <;> decide

theorem known_dir_ignores_stated (stated : Listed) :
    classOf .dir stated = .descend := by
  cases stated <;> decide

theorem known_file_ignores_stated (stated : Listed) :
    classOf .file stated = .keep := by
  cases stated <;> decide

def needsStat : Listed → Bool
  | .unknown => true
  | _ => false

theorem unknown_needs_stat :
    needsStat .unknown = true := by
  decide

theorem known_needs_no_stat :
    needsStat .dir = false ∧ needsStat .file = false ∧ needsStat .symlink = false := by
  decide

def maxEntries : Nat := 400000

def visitAllowed (visited : Nat) : Bool :=
  decide (visited < maxEntries)

theorem visit_admits_last :
    visitAllowed (maxEntries - 1) = true := by
  decide

theorem visit_refuses_at_cap :
    visitAllowed maxEntries = false := by
  decide
