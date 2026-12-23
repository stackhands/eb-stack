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
  let resolved :=
    if listed = .unknown && stated = .dir then .file
    else if listed = .unknown then stated
    else listed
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
