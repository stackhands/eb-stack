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

def dirFlush (_nonblock _directory : Bool) (n : Node) : Flush :=
  match n with
  | Node.dir => Flush.refused
  | _ => Flush.refused

theorem dir_flush_keeps_directory (nonblock directory : Bool) :
    dirFlush nonblock directory Node.dir = Flush.flushed := by
  cases nonblock <;> cases directory <;> decide
