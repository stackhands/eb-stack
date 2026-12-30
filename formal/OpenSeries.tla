---- MODULE OpenSeries ----
\* Source: src/version.rs
\* Covers: below_next_series, series_ceiling
EXTENDS Naturals

CONSTANTS IgnoreEarlierBound, RejectInside, TypeBroken

VARIABLES phase, saturated, earlierKind, pastEarlierBound, admitted

vars == <<phase, saturated, earlierKind, pastEarlierBound, admitted>>

Init ==
    /\ phase = IF TypeBroken THEN "lost" ELSE "start"
    /\ saturated \in BOOLEAN
    /\ earlierKind \in {"before", "same", "past"}
    /\ pastEarlierBound \in BOOLEAN
    /\ admitted = FALSE

Decide ==
    /\ phase = "start"
    /\ admitted' =
         IF saturated
         THEN /\ (IgnoreEarlierBound \/ ~pastEarlierBound)
              /\ earlierKind # "past"
              /\ ~RejectInside
         ELSE earlierKind # "past"
    /\ phase' = "done"
    /\ UNCHANGED <<saturated, earlierKind, pastEarlierBound>>

Done ==
    /\ phase \in {"done", "lost"}
    /\ UNCHANGED vars

Next == Decide \/ Done

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"start", "done"}
    /\ saturated \in BOOLEAN
    /\ earlierKind \in {"before", "same", "past"}
    /\ pastEarlierBound \in BOOLEAN
    /\ admitted \in BOOLEAN

OpenSeriesBelowEarlier ==
    (phase = "done" /\ saturated /\ pastEarlierBound) => ~admitted

OpenSeriesKeepsInside ==
    (phase = "done" /\ saturated /\ ~pastEarlierBound /\ earlierKind # "past") => admitted
====
