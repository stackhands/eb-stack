---- MODULE Schedule ----
EXTENDS Naturals, FiniteSets

CONSTANTS Workers, Tasks, Needs, Exclusive, IgnoreNeeds
CONSTANTS IgnoreWorkerBound, IgnoreExclusive

\* The model checker rejects :> in a config value.
NeedsChain == [t \in Tasks |-> IF t = 1 THEN {} ELSE {1}]
NeedsNone == [t \in Tasks |-> {}]

VARIABLES state, running

vars == <<state, running>>

Init ==
    /\ state = [t \in Tasks |-> "waiting"]
    /\ running = {}

Ready(t) ==
    /\ state[t] = "waiting"
    /\ IgnoreNeeds \/ \A d \in Needs[t] : state[d] = "done"

Start(t) ==
    /\ Ready(t)
    /\ IgnoreWorkerBound \/ Cardinality(running) < Workers
    /\ IgnoreExclusive \/ Exclusive \cap running = {}
    /\ IgnoreExclusive \/ (t \in Exclusive => running = {})
    /\ state' = [state EXCEPT ![t] = "running"]
    /\ running' = running \cup {t}

Finish(t) ==
    /\ state[t] = "running"
    /\ state' = [state EXCEPT ![t] = "done"]
    /\ running' = running \ {t}

Stop ==
    /\ \A t \in Tasks : state[t] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E t \in Tasks : Start(t)
    \/ \E t \in Tasks : Finish(t)
    \/ Stop

Spec == Init /\ [][Next]_vars

NeedsComeFirst ==
    \A t \in Tasks : state[t] \in {"running", "done"} => \A d \in Needs[t] : state[d] = "done"

WorkerBound == Cardinality(running) <= Workers

ExclusiveAlone ==
    (Exclusive \cap running) # {} => Cardinality(running) = 1
====
