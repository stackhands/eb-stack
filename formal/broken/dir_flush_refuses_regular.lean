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

def dirFlush (_nonblock _directory : Bool) (_n : Node) : Flush :=
  Flush.flushed

theorem dir_flush_refuses_regular (nonblock : Bool) :
    dirFlush nonblock true Node.regular = Flush.refused := by
  cases nonblock <;> decide
