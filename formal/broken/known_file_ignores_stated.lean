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
  | .file, .file => .keep
  | .file, _ => .skip
  | .symlink, _ => .skip
  | .unknown, .dir => .descend
  | .unknown, .file => .keep
  | .unknown, .symlink => .skip
  | .unknown, .unknown => .skip

theorem known_file_ignores_stated (stated : Listed) :
    classOf .file stated = .keep := by
  cases stated <;> decide
