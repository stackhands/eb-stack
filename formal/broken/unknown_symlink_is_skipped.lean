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
  | .unknown, .symlink => .descend
  | .unknown, .unknown => .skip

theorem unknown_symlink_is_skipped :
    classOf .unknown .symlink = .skip := by
  decide
