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
  | .symlink, _ => .descend
  | .unknown, .dir => .descend
  | .unknown, .file => .keep
  | .unknown, .symlink => .skip
  | .unknown, .unknown => .skip

theorem symlink_is_not_followed (stated : Listed) :
    classOf .symlink stated = .skip := by
  cases stated <;> decide
