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

def lockWrite (_classify _nonblock : Bool) (_n : Node) : Flush :=
  Flush.refused

theorem lock_write_keeps_regular (classify nonblock : Bool) :
    lockWrite classify nonblock Node.regular = Flush.flushed := by
  cases classify <;> cases nonblock <;> decide
