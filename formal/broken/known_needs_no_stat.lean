inductive Listed where
  | dir
  | file
  | symlink
  | unknown
  deriving DecidableEq, Repr

def needsStat : Listed → Bool
  | _ => true

theorem known_needs_no_stat :
    needsStat .dir = false ∧ needsStat .file = false ∧ needsStat .symlink = false := by
  decide
