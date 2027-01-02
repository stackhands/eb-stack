import ComparatorChallenges.DirFlushModel

theorem dir_flush_keeps_directory (nonblock directory : Bool) :
    dirFlush nonblock directory Node.dir = Flush.flushed := by
  decide +revert

theorem dir_flush_refuses_fifo (directory : Bool) :
    dirFlush true directory Node.fifo = Flush.refused := by
  decide +revert

theorem dir_flush_refuses_regular (nonblock : Bool) :
    dirFlush nonblock true Node.regular = Flush.refused := by
  decide +revert

theorem lock_write_keeps_regular (classify nonblock : Bool) :
    lockWrite classify nonblock Node.regular = Flush.flushed := by
  decide +revert

theorem lock_write_refuses_fifo (nonblock : Bool) :
    lockWrite true nonblock Node.fifo = Flush.refused := by
  decide +revert
