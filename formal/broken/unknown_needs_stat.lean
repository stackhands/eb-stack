inductive Listed where
  | dir
  | file
  | symlink
  | unknown
  deriving DecidableEq, Repr

def needsStat : Listed → Bool
  | _ => false

theorem unknown_needs_stat :
    needsStat .unknown = true := by
  decide
