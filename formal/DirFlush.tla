---- MODULE DirFlush ----
\* Models sync_directory in src/ledger.rs and fsync_dir in src/ledger_maintenance.rs.
CONSTANTS DropNonblock, DropDirectory, FlushRegular, RefuseDir, BlockFlush

VARIABLES node, flush

vars == <<node, flush>>

Init ==
  /\ node \in {"dir", "regular", "fifo"}
  /\ flush = "pending"

Open ==
  /\ flush = "pending"
  /\ flush' =
       IF node = "dir" THEN IF RefuseDir THEN "refused" ELSE "flushed"
       ELSE IF node = "regular" THEN IF DropDirectory \/ FlushRegular THEN "flushed" ELSE "refused"
       ELSE IF DropNonblock \/ DropDirectory \/ BlockFlush THEN "blocked"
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

====
