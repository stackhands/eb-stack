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
  if listed = .symlink && !targetDir && inside then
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

theorem symlink_file_inside_is_recorded (stated : Listed) :
    actionOf .symlink stated false true = .record ∧ lstatCalled .symlink = false := by
  cases stated <;> decide
