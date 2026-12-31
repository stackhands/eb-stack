/-
  Source: src/ledger.rs, src/ledger_maintenance.rs, src/campaign.rs,
  src/inode_budget.rs, src/schedule_run.rs
  Covers: sync_directory, fsync_dir, open_lock_file, open_lock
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
