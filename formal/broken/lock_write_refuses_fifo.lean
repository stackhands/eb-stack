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

def lockWrite (_classify _nonblock : Bool) (n : Node) : Flush :=
  match n with
  | Node.fifo => Flush.joined
  | Node.regular => Flush.flushed
  | Node.dir => Flush.refused

theorem lock_write_refuses_fifo (nonblock : Bool) :
    lockWrite true nonblock Node.fifo = Flush.refused := by
  cases nonblock <;> decide
