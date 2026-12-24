inductive Reopen where
  | emptyPath
  | procFd
  | byPath
  deriving DecidableEq, Repr

def inodeReopen (how : Reopen) : Bool :=
  match how with
  | Reopen.emptyPath => true
  | Reopen.procFd => true
  | Reopen.byPath => true

theorem path_reopen_drops_inode :
    inodeReopen Reopen.byPath = false := by decide
