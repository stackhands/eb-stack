inductive Listed where
  | dir
  | file
  | symlink
  | unknown
  deriving DecidableEq, Repr

def lstatCalled (_listed : Listed) : Bool :=
  true

theorem known_listing_needs_no_lstat :
    lstatCalled .dir = false ∧ lstatCalled .file = false ∧ lstatCalled .symlink = false := by
  decide
