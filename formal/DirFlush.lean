/-
  Data invariants for sync_directory in src/ledger.rs, fsync_dir in src/ledger_maintenance.rs, open_lock_file in src/campaign.rs, open_lock in src/inode_budget.rs, and open_lock in src/schedule_run.rs.
-/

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

def dirFlush (nonblock directory : Bool) (n : Node) : Flush :=
  match n with
  | Node.dir => Flush.flushed
  | Node.regular => if directory then Flush.refused else Flush.flushed
  | Node.fifo => if directory || nonblock then Flush.refused else Flush.blocked

def lockWrite (classify nonblock : Bool) (n : Node) : Flush :=
  match n with
  | Node.regular => Flush.flushed
  | Node.dir => Flush.refused
  | Node.fifo =>
      if classify then Flush.refused
      else if nonblock then Flush.joined
      else Flush.blocked

theorem dir_flush_keeps_directory (nonblock directory : Bool) :
    dirFlush nonblock directory Node.dir = Flush.flushed := by
  cases nonblock <;> cases directory <;> decide

theorem dir_flush_refuses_fifo (directory : Bool) :
    dirFlush true directory Node.fifo = Flush.refused := by
  cases directory <;> decide

theorem dir_flush_refuses_regular (nonblock : Bool) :
    dirFlush nonblock true Node.regular = Flush.refused := by
  cases nonblock <;> decide

theorem lock_write_keeps_regular (classify nonblock : Bool) :
    lockWrite classify nonblock Node.regular = Flush.flushed := by
  cases classify <;> cases nonblock <;> decide

theorem lock_write_refuses_fifo (nonblock : Bool) :
    lockWrite true nonblock Node.fifo = Flush.refused := by
  cases nonblock <;> decide
