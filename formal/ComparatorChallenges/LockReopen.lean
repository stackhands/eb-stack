import ComparatorChallenges.LockReopenModel

theorem empty_path_reopen_keeps_inode :
    inodeReopen Reopen.emptyPath = true := by
  exact of_decide_eq_true rfl

theorem proc_reopen_keeps_inode :
    inodeReopen Reopen.procFd = true := by
  exact of_decide_eq_true rfl

theorem path_reopen_drops_inode :
    inodeReopen Reopen.byPath = false := by
  exact of_decide_eq_true rfl

theorem exclusive_create_keeps_requested_mode :
    createdMode 438 false = 438 := by
  exact of_decide_eq_true rfl

theorem record_lock_refuses_fifo :
    recordLock true Node.fifo = Flush.refused := by
  exact of_decide_eq_true rfl

theorem record_lock_keeps_regular :
    recordLock true Node.regular = Flush.flushed := by
  exact of_decide_eq_true rfl
