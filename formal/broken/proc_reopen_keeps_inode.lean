inductive Reopen where
  | emptyPath
  | procFd
  | byPath
  deriving DecidableEq, Repr

def inodeReopen (how : Reopen) : Bool :=
  match how with
  | Reopen.emptyPath => true
  | Reopen.procFd => false
  | Reopen.byPath => false

theorem proc_reopen_keeps_inode :
    inodeReopen Reopen.procFd = true := by decide
