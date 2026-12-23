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
  | .unknown, .file => .skip
  | .unknown, .symlink => .skip
  | .unknown, .unknown => .skip

theorem unknown_file_is_kept :
    classOf .unknown .file = .keep := by
  decide
