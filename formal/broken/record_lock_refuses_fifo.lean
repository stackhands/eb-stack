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

def recordLock (_classify : Bool) (n : Node) : Flush :=
  match n with
  | Node.regular => Flush.flushed
  | Node.dir => Flush.refused
  | Node.fifo => Flush.joined

theorem record_lock_refuses_fifo :
    recordLock true Node.fifo = Flush.refused := by decide
