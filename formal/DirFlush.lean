/-
  Data invariants for sync_directory in src/ledger.rs and fsync_dir in src/ledger_maintenance.rs.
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
  deriving DecidableEq, Repr

def dirFlush (nonblock directory : Bool) (n : Node) : Flush :=
  match n with
  | Node.dir => Flush.flushed
  | Node.regular => if directory then Flush.refused else Flush.flushed
  | Node.fifo => if directory || nonblock then Flush.refused else Flush.blocked

theorem dir_flush_keeps_directory (nonblock directory : Bool) :
    dirFlush nonblock directory Node.dir = Flush.flushed := by
  cases nonblock <;> cases directory <;> decide

theorem dir_flush_refuses_fifo (directory : Bool) :
    dirFlush true directory Node.fifo = Flush.refused := by
  cases directory <;> decide

theorem dir_flush_refuses_regular (nonblock : Bool) :
    dirFlush nonblock true Node.regular = Flush.refused := by
  cases nonblock <;> decide
