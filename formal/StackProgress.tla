---- MODULE StackProgress ----
\* Source: src/schedule.rs, src/schedule_run.rs
\* Covers: RunState.progress, RunState.frontier, run_stack_progress
EXTENDS Naturals, FiniteSets

CONSTANTS TypeBroken, SwapCounts, DropCount, DirectOnly, IgnoreExclusive, AcceptOther, WriteState

VARIABLES phase, state, exclusive, samePlan, status, counts, accepted, after

vars == <<phase, state, exclusive, samePlan, status, counts, accepted, after>>

Tasks == 1..3
Recorded == {"open", "done", "running", "failed"}
Statuses == {"done", "running", "failed", "ready", "waiting", "blocked"}

Needs(t) == IF t = 1 THEN {} ELSE {t - 1}

Blocked2 == state[2] # "done" /\ state[1] = "failed"
Blocked3 == state[3] # "done" /\ (state[2] = "failed" \/ Blocked2)

Closure(t) == CASE t = 1 -> FALSE [] t = 2 -> Blocked2 [] OTHER -> Blocked3

Seen(t) ==
    IF DirectOnly
    THEN state[t] # "done" /\ \E n \in Needs(t) : state[n] = "failed"
    ELSE Closure(t)

NeedsDone(t) == \A n \in Needs(t) : state[n] = "done"

NextReady(t) == state[t] = "open" /\ ~Closure(t) /\ NeedsDone(t) /\ ~exclusive

Report(t) ==
    CASE state[t] # "open" -> state[t]
      [] Seen(t) -> "blocked"
      [] NeedsDone(t) /\ (IgnoreExclusive \/ ~exclusive) -> "ready"
      [] OTHER -> "waiting"

Tally(s) == Cardinality({t \in Tasks : Report(t) = s})

Init ==
    /\ phase = IF TypeBroken THEN "lost" ELSE "start"
    /\ state \in [Tasks -> Recorded]
    /\ exclusive \in BOOLEAN
    /\ samePlan \in BOOLEAN
    /\ status = [t \in Tasks |-> "none"]
    /\ counts = [s \in Statuses |-> 0]
    /\ accepted = FALSE
    /\ after = state

Run ==
    /\ phase = "start"
    /\ accepted' = (samePlan \/ AcceptOther)
    /\ status' = IF accepted' THEN [t \in Tasks |-> Report(t)] ELSE status
    /\ counts' = IF accepted'
                  THEN [s \in Statuses |->
                          IF SwapCounts /\ s = "waiting" THEN Tally("ready")
                          ELSE IF SwapCounts /\ s = "ready" THEN Tally("waiting")
                          ELSE IF DropCount /\ s = "blocked" THEN 0
                          ELSE Tally(s)]
                  ELSE counts
    /\ after' = IF WriteState THEN [state EXCEPT ![1] = "running"] ELSE state
    /\ phase' = "done"
    /\ UNCHANGED <<state, exclusive, samePlan>>

Done ==
    /\ phase \in {"done", "lost"}
    /\ UNCHANGED vars

Next == Run \/ Done

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"start", "done"}
    /\ state \in [Tasks -> Recorded]
    /\ after \in [Tasks -> Recorded]
    /\ exclusive \in BOOLEAN
    /\ samePlan \in BOOLEAN
    /\ accepted \in BOOLEAN
    /\ \A t \in Tasks : status[t] \in Statuses \cup {"none"}
    /\ \A s \in Statuses : counts[s] \in 0..3

Reported == phase = "done" /\ accepted

OneStatusEach ==
    Reported => \A s \in Statuses : counts[s] = Cardinality({t \in Tasks : status[t] = s})

CountsSumToTotal ==
    Reported =>
        counts["done"] + counts["running"] + counts["failed"] + counts["ready"]
            + counts["waiting"] + counts["blocked"] = Cardinality(Tasks)

BlockedIsClosure ==
    Reported => \A t \in Tasks : (status[t] = "blocked") <=> (state[t] = "open" /\ Closure(t))

ReadyMatchesNext ==
    Reported => \A t \in Tasks : (status[t] = "ready") <=> NextReady(t)

OtherPlanRefused ==
    phase = "done" => accepted = samePlan

WritesNothing ==
    after = state
====
