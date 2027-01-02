import ComparatorChallenges.LockReopenModel

theorem empty_path_reopen_keeps_inode :
    inodeReopen Reopen.emptyPath = true := by decide

theorem proc_reopen_keeps_inode :
    inodeReopen Reopen.procFd = true := by decide

theorem path_reopen_drops_inode :
    inodeReopen Reopen.byPath = false := by decide

theorem exclusive_create_keeps_requested_mode :
    createdMode 438 false = 438 := by decide

theorem record_lock_refuses_fifo :
    recordLock true Node.fifo = Flush.refused := by decide

theorem record_lock_keeps_regular :
    recordLock true Node.regular = Flush.flushed := by decide
