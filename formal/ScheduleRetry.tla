---- MODULE ScheduleRetry ----
\* Models RunState.retry in src/schedule.rs and the retry step of run_stack_next and run_stack_fill in src/schedule_run.rs.
\* Those two functions write the state file only after every retry in the call is accepted.
EXTENDS Naturals

CONSTANTS MaxRetries, RefuseFailed, RetryDone, RetryHeld, RetryOpen, RetryUnknown
CONSTANTS ForgetCount, CountRefusal, IgnoreNeeds, MarkDone, FreeHeld
CONSTANTS CommitPartial, WriteOnRefuse, DropSameCall

VARIABLES state, retries, last, before, after, outcome, beforeCount, afterCount
VARIABLES saved, savedCount, callReport, callTask, callRetry, callNext

vars == <<state, retries, last, before, after, outcome, beforeCount, afterCount, saved, savedCount, callReport, callTask, callRetry, callNext>>

Tasks == {1, 2}
Asked == {1, 2, 3}

Init ==
    /\ state = [t \in Tasks |-> "open"]
    /\ retries = [t \in Tasks |-> 0]
    /\ last = "none"
    /\ before = "none"
    /\ after = "none"
    /\ outcome = "none"
    /\ beforeCount = 0
    /\ afterCount = 0
    /\ saved = [t \in Tasks |-> "none"]
    /\ savedCount = [t \in Tasks |-> 0]
    /\ callReport = "none"
    /\ callTask = 0
    /\ callRetry = 0
    /\ callNext = 0

ClearCall ==
    /\ saved' = [t \in Tasks |-> "none"]
    /\ savedCount' = [t \in Tasks |-> 0]
    /\ callReport' = "none"
    /\ callTask' = 0
    /\ callRetry' = 0
    /\ callNext' = 0

Ready(t) ==
    /\ state[t] = "open"
    /\ (IgnoreNeeds \/ (t = 2 => state[1] = "done"))

Hand(t) ==
    /\ Ready(t)
    /\ state' = [state EXCEPT ![t] = "held"]
    /\ last' = "hand"
    /\ UNCHANGED <<retries, before, after, outcome, beforeCount, afterCount>>
    /\ ClearCall

End(t) ==
    /\ state[t] = "held"
    /\ state' \in {[state EXCEPT ![t] = "done"], [state EXCEPT ![t] = "failed"]}
    /\ last' = "end"
    /\ UNCHANGED <<retries, before, after, outcome, beforeCount, afterCount>>
    /\ ClearCall

Seen(t) == IF t \in Tasks THEN state[t] ELSE "unknown"

Accepts(t) ==
    CASE Seen(t) = "failed" -> ~RefuseFailed
      [] Seen(t) = "done" -> RetryDone
      [] Seen(t) = "held" -> RetryHeld
      [] Seen(t) = "open" -> RetryOpen
      [] OTHER -> RetryUnknown

Retry(t) ==
    /\ IF t \in Tasks THEN retries[t] < MaxRetries ELSE TRUE
    /\ last' = "retry"
    /\ before' = Seen(t)
    /\ beforeCount' = IF t \in Tasks THEN retries[t] ELSE 0
    /\ IF Accepts(t)
        THEN /\ outcome' = "returned"
             /\ IF t \in Tasks
                 THEN /\ state' = [state EXCEPT ![t] = IF MarkDone THEN "done" ELSE "open"]
                      /\ retries' = [retries EXCEPT ![t] = IF ForgetCount THEN @ ELSE @ + 1]
                 ELSE UNCHANGED <<state, retries>>
        ELSE /\ outcome' = "refused"
             /\ IF t \in Tasks /\ CountRefusal
                 THEN /\ retries' = [retries EXCEPT ![t] = @ + 1]
                      /\ UNCHANGED state
                 ELSE IF t \in Tasks /\ FreeHeld /\ state[t] = "held"
                      THEN /\ state' = [state EXCEPT ![t] = "open"]
                           /\ UNCHANGED retries
                      ELSE UNCHANGED <<state, retries>>
    /\ after' = IF t \in Tasks THEN state'[t] ELSE "unknown"
    /\ afterCount' = IF t \in Tasks THEN retries'[t] ELSE 0
    /\ ClearCall

Apply(st, rs, t) ==
    IF t \in Tasks /\ st[t] = "failed" /\ rs[t] < MaxRetries
    THEN [ok |-> TRUE,
          state |-> [st EXCEPT ![t] = "open"],
          retries |-> [rs EXCEPT ![t] = @ + 1]]
    ELSE [ok |-> FALSE, state |-> st, retries |-> rs]

Reported(r, kind) ==
    IF r = 0
    THEN [ok |-> TRUE, state |-> state]
    ELSE IF state[r] = "held"
         THEN [ok |-> TRUE, state |-> [state EXCEPT ![r] = kind]]
         ELSE [ok |-> FALSE, state |-> state]

Commit(r, kind, q1, q2) ==
    LET mem == Reported(r, kind)
        step1 == Apply(mem.state, retries, q1)
        step2 == IF q2 = 0 THEN step1 ELSE Apply(step1.state, step1.retries, q2)
        accept == mem.ok /\ step1.ok /\ step2.ok
        drop == DropSameCall /\ r \in Tasks /\ kind = "failed" /\ q1 = r /\ q2 = 0 /\ mem.ok /\ step1.ok
        partial == CommitPartial /\ mem.ok /\ step1.ok /\ ~step2.ok /\ q2 # 0
        writeRefuse == WriteOnRefuse /\ mem.ok /\ ~accept /\ ~partial
    IN /\ last' = "commit"
       /\ saved' = state
       /\ savedCount' = retries
       /\ callReport' = IF r = 0 THEN "none" ELSE kind
       /\ callTask' = r
       /\ callRetry' = q1
       /\ callNext' = q2
       /\ before' = IF q1 \in Tasks THEN state[q1] ELSE "unknown"
       /\ beforeCount' = IF q1 \in Tasks THEN retries[q1] ELSE 0
       /\ IF drop
           THEN /\ outcome' = "returned"
                /\ state' = mem.state
                /\ retries' = retries
           ELSE IF accept
           THEN /\ outcome' = "returned"
                /\ state' = step2.state
                /\ retries' = step2.retries
           ELSE IF partial
           THEN /\ outcome' = "refused"
                /\ state' = step1.state
                /\ retries' = step1.retries
           ELSE IF writeRefuse
           THEN /\ outcome' = "refused"
                /\ state' = mem.state
                /\ UNCHANGED retries
           ELSE /\ outcome' = "refused"
                /\ UNCHANGED <<state, retries>>
       /\ after' = IF q1 \in Tasks THEN state'[q1] ELSE "unknown"
       /\ afterCount' = IF q1 \in Tasks THEN retries'[q1] ELSE 0

Idle == UNCHANGED vars

Next ==
    \/ \E t \in Tasks : Hand(t) \/ End(t)
    \/ \E t \in Asked : Retry(t)
    \/ \E r \in Tasks : \E kind \in {"done", "failed"} :
         \E q1 \in Asked : \E q2 \in {0, 1, 2, 3} : Commit(r, kind, q1, q2)
    \/ \E q1 \in Asked : \E q2 \in {0, 1, 2, 3} : Commit(0, "none", q1, q2)
    \/ Idle

Spec == Init /\ [][Next]_vars

FailedRetryIsReady ==
    (last = "retry" /\ before = "failed") => (outcome = "returned" /\ after = "open")

DoneRetryIsRefused ==
    (last = "retry" /\ before = "done") => (outcome = "refused" /\ after = "done")

HeldRetryIsRefused ==
    (last = "retry" /\ before = "held") => (outcome = "refused" /\ after = "held")

OpenRetryIsRefused ==
    (last = "retry" /\ before = "open") => (outcome = "refused" /\ after = "open")

UnknownRetryIsRefused ==
    (last = "retry" /\ before = "unknown") => (outcome = "refused" /\ after = "unknown")

RetryIsCounted ==
    (last = "retry" /\ before = "failed") => afterCount = beforeCount + 1

RefusedRetryKeepsCount ==
    (last = "retry" /\ outcome = "refused") => (afterCount = beforeCount /\ after = before)

NeedsComeFirst ==
    state[2] \in {"held", "done"} => state[1] = "done"

RefusedCallKeepsState ==
    IF last = "commit" /\ outcome = "refused"
    THEN state = saved /\ retries = savedCount
    ELSE TRUE

FailedSameCallReturns ==
    \A t \in Tasks :
        IF last = "commit" /\ callReport = "failed" /\ callTask = t /\ callRetry = t
           /\ callNext = 0 /\ saved[t] = "held" /\ savedCount[t] < MaxRetries
        THEN outcome = "returned" /\ state[t] = "open" /\ retries[t] = savedCount[t] + 1
        ELSE TRUE
====
