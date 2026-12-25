/-
  Data invariants for open_classified_regular in src/classified_open.rs.
  open_lock_file in src/campaign.rs, open_lock in src/inode_budget.rs, open_lock in src/schedule_run.rs, open_record_lock in src/ledger.rs, and tile_writer_lock in src/ledger.rs call it.
-/

inductive Reopen where
  | emptyPath
  | procFd
  | byPath
  deriving DecidableEq, Repr

def inodeReopen (how : Reopen) : Bool :=
  match how with
  | Reopen.emptyPath => true
  | Reopen.procFd => true
  | Reopen.byPath => false

theorem empty_path_reopen_keeps_inode :
    inodeReopen Reopen.emptyPath = true := by decide

theorem proc_reopen_keeps_inode :
    inodeReopen Reopen.procFd = true := by decide

theorem path_reopen_drops_inode :
    inodeReopen Reopen.byPath = false := by decide

def createdMode (requested : Nat) (privateDefault : Bool) : Nat :=
  if privateDefault then 384 else requested

theorem exclusive_create_keeps_requested_mode :
    createdMode 438 false = 438 := by decide

inductive Node where
  | dir
  | regular
  | fifo
  deriving DecidableEq, Repr

inductive Flush where
  | flushed
  | refused
  | blocked
  | joined
  deriving DecidableEq, Repr

def recordLock (classify : Bool) (n : Node) : Flush :=
  match n with
  | Node.regular => Flush.flushed
  | Node.dir => Flush.refused
  | Node.fifo => if classify then Flush.refused else Flush.joined

theorem record_lock_refuses_fifo :
    recordLock true Node.fifo = Flush.refused := by decide

theorem record_lock_keeps_regular :
    recordLock true Node.regular = Flush.flushed := by decide
