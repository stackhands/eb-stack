inductive Reopen where
  | emptyPath
  | procFd
  | byPath
  deriving DecidableEq, Repr

def inodeReopen (how : Reopen) : Bool :=
  match how with
  | Reopen.emptyPath => false
  | Reopen.procFd => true
  | Reopen.byPath => false

theorem empty_path_reopen_keeps_inode :
    inodeReopen Reopen.emptyPath = true := by decide
