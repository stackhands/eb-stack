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
  if listed = .symlink && !inside && targetDir then
    .descend
  else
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

theorem escaping_symlink_is_skipped (stated : Listed) (targetDir : Bool) :
    actionOf .symlink stated targetDir false = .skip ∧ lstatCalled .symlink = false := by
  cases stated <;> cases targetDir <;> decide
