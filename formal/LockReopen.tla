---- MODULE LockReopen ----
\* Models open_classified_regular in src/classified_open.rs.
\* open_lock_file in src/campaign.rs, open_lock in src/inode_budget.rs, open_lock in src/schedule_run.rs, open_record_lock in src/ledger.rs, and tile_writer_lock in src/ledger.rs call it.

CONSTANTS ProcOnly, ReopenByPath, PrivateMode, JoinFifo, SkipRecordClassify

VARIABLES node, phase, held, mode, record

vars == <<node, phase, held, mode, record>>

Init ==
  /\ node \in {"absent", "regular", "fifo"}
  /\ phase = "classify"
  /\ held = "pending"
  /\ mode = "unset"
  /\ record = "pending"

Classify ==
  /\ phase = "classify"
  /\ UNCHANGED node
  /\ UNCHANGED mode
  /\ IF node = "absent"
     THEN /\ phase' = "create"
          /\ UNCHANGED held
          /\ UNCHANGED record
     ELSE IF node = "regular"
          THEN /\ phase' = "reopen"
               /\ UNCHANGED held
               /\ UNCHANGED record
          ELSE /\ phase' = "done"
               /\ held' = IF JoinFifo THEN "joined" ELSE "refused"
               /\ record' = IF JoinFifo THEN "joined" ELSE "refused"

Create ==
  /\ phase = "create"
  /\ phase' = "done"
  /\ held' = "taken"
  /\ mode' = IF PrivateMode THEN "private" ELSE "requested"
  /\ record' = "taken"
  /\ UNCHANGED node

Reopen ==
  /\ phase = "reopen"
  /\ phase' = "done"
  /\ mode' = "existing"
  /\ UNCHANGED node
  /\ IF ProcOnly
     THEN /\ held' = "failed"
          /\ record' = "pending"
     ELSE IF ReopenByPath
          THEN /\ held' = "replaced"
               /\ record' = "taken"
          ELSE /\ held' = "taken"
               /\ record' = IF SkipRecordClassify THEN "joined" ELSE "taken"

Done ==
  /\ phase = "done"
  /\ UNCHANGED vars

Next == Classify \/ Create \/ Reopen \/ Done
Spec == Init /\ [][Next]_vars

FifoIsRefused == (node = "fifo" /\ phase = "done") => held = "refused"
RegularIsTaken == (node = "regular" /\ phase = "done") => held = "taken"
AbsentUsesRequestedMode == (node = "absent" /\ phase = "done") => mode = "requested"
RecordFollowsClassify ==
  (phase = "done" /\ held = "taken" /\ node = "regular") => record = "taken"

====
