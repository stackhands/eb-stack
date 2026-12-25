---- MODULE DirFlush ----
\* Models sync_directory in src/ledger.rs, fsync_dir in src/ledger_maintenance.rs, open_lock_file in src/campaign.rs, open_lock in src/inode_budget.rs, and open_lock in src/schedule_run.rs.
CONSTANTS DropNonblock, DropDirectory, FlushRegular, BlockLock, RefuseDir, RefuseLock, BlockFlush, JoinLock

VARIABLES node, flush, held

vars == <<node, flush, held>>

Init ==
  /\ node \in {"dir", "regular", "fifo"}
  /\ flush = "pending"
  /\ held = "pending"

Open ==
  /\ flush = "pending"
  /\ flush' =
       IF node = "dir" THEN IF RefuseDir THEN "refused" ELSE "flushed"
       ELSE IF node = "regular" THEN IF DropDirectory \/ FlushRegular THEN "flushed" ELSE "refused"
       ELSE IF DropNonblock \/ DropDirectory \/ BlockFlush THEN "blocked"
       ELSE "refused"
  /\ held' =
       IF node = "regular" THEN IF RefuseLock THEN "refused" ELSE "taken"
       ELSE IF node = "dir" THEN "refused"
       ELSE IF JoinLock \/ BlockLock THEN "joined"
       ELSE IF DropNonblock THEN "blocked"
       ELSE "refused"
  /\ UNCHANGED node

Done ==
  /\ flush # "pending"
  /\ UNCHANGED vars

Next == Open \/ Done
Spec == Init /\ [][Next]_vars

DirectoryIsFlushed == (node = "dir" /\ flush # "pending") => flush = "flushed"
FifoFlushReturns == (node = "fifo" /\ flush # "pending") => flush # "blocked"
RegularFlushIsRefused == (node = "regular" /\ flush # "pending") => flush = "refused"
RegularLockIsTaken == (node = "regular" /\ held # "pending") => held = "taken"
FifoLockReturns == (node = "fifo" /\ held # "pending") => held = "refused"

====
