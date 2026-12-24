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
  | Node.regular => Flush.refused
  | Node.dir => Flush.refused
  | Node.fifo => Flush.refused

theorem record_lock_keeps_regular :
    recordLock true Node.regular = Flush.flushed := by decide
