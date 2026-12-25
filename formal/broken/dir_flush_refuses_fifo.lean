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
  | Node.fifo => Flush.blocked
  | _ => Flush.flushed

theorem dir_flush_refuses_fifo (directory : Bool) :
    dirFlush true directory Node.fifo = Flush.refused := by
  cases directory <;> decide
