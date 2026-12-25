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
  if listed = .unknown && stated = .unknown then
    .skip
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

theorem unknown_other_is_recorded (targetDir inside : Bool) :
    actionOf .unknown .unknown targetDir inside = .record ∧ lstatCalled .unknown = true := by
  cases targetDir <;> cases inside <;> decide
