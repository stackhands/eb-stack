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
  | .dir, .dir => .descend
  | .dir, _ => .skip
  | .file, _ => .keep
  | .symlink, _ => .skip
  | .unknown, .dir => .descend
  | .unknown, .file => .keep
  | .unknown, .symlink => .skip
  | .unknown, .unknown => .skip

theorem known_dir_ignores_stated (stated : Listed) :
    classOf .dir stated = .descend := by
  cases stated <;> decide
