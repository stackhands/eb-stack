/-
  Data invariants for action_of and lstat_called in src/easyconfig_tree.rs.
-/

inductive Listed where
  | dir
  | file
  | symlink
  | unknown
  deriving DecidableEq, Repr

inductive Action where
  | descend
  | record
  | skip
  deriving DecidableEq, Repr

def actionOf (listed stated : Listed) (targetDir inside : Bool) : Action :=
  let resolved := if listed = .unknown then stated else listed
  if resolved = .symlink && !inside then
    .skip
  else if resolved = .dir then
    .descend
  else if resolved = .symlink && targetDir then
    .descend
  else
    .record

def lstatCalled (listed : Listed) : Bool :=
  listed = .unknown

theorem unknown_dir_is_descended (targetDir inside : Bool) :
    actionOf .unknown .dir targetDir inside = .descend ∧ lstatCalled .unknown = true := by
  cases targetDir <;> cases inside <;> decide

theorem unknown_file_is_recorded (targetDir inside : Bool) :
    actionOf .unknown .file targetDir inside = .record ∧ lstatCalled .unknown = true := by
  cases targetDir <;> cases inside <;> decide

theorem unknown_symlink_dir_inside_is_descended :
    actionOf .unknown .symlink true true = .descend ∧ lstatCalled .unknown = true := by
  decide

theorem unknown_other_is_recorded (targetDir inside : Bool) :
    actionOf .unknown .unknown targetDir inside = .record ∧ lstatCalled .unknown = true := by
  cases targetDir <;> cases inside <;> decide

theorem unknown_escaping_symlink_is_skipped (targetDir : Bool) :
    actionOf .unknown .symlink targetDir false = .skip ∧ lstatCalled .unknown = true := by
  cases targetDir <;> decide

theorem known_listing_needs_no_lstat :
    lstatCalled .dir = false ∧ lstatCalled .file = false ∧ lstatCalled .symlink = false := by
  decide

theorem symlink_dir_inside_is_descended (stated : Listed) :
    actionOf .symlink stated true true = .descend ∧ lstatCalled .symlink = false := by
  cases stated <;> decide

theorem escaping_symlink_is_skipped (stated : Listed) (targetDir : Bool) :
    actionOf .symlink stated targetDir false = .skip ∧ lstatCalled .symlink = false := by
  cases stated <;> cases targetDir <;> decide

theorem symlink_file_inside_is_recorded (stated : Listed) :
    actionOf .symlink stated false true = .record ∧ lstatCalled .symlink = false := by
  cases stated <;> decide
