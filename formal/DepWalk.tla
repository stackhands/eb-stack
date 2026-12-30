---- MODULE DepWalk ----
\* Models class_of, classify_entry and visit_allowed in src/dep_versions.rs.
EXTENDS Naturals

CONSTANTS MaxEntries, StatUnknown, FollowSymlink, AdmitPast, StatKnown, SkipUnknownFile, FollowUnknownSymlink, KeepUnknownOther

VARIABLES listing, stated, phase, decision, statCalled, visited, stopped

vars == <<listing, stated, phase, decision, statCalled, visited, stopped>>

statedClass ==
    CASE stated = "dir" -> "descend"
      [] stated = "file" -> "keep"
      [] OTHER -> "skip"

Init ==
    /\ listing \in {"dir", "file", "symlink", "unknown"}
    /\ stated \in {"dir", "file", "symlink", "unknown"}
    /\ phase = "look"
    /\ decision = "pending"
    /\ statCalled = FALSE
    /\ visited = 0
    /\ stopped = FALSE

DecideKnown ==
    /\ phase = "look"
    /\ listing \in {"dir", "file", "symlink"}
    /\ LET follow == listing = "symlink" /\ FollowSymlink /\ stated = "dir"
       IN /\ statCalled' = (follow \/ (StatKnown /\ listing \in {"dir", "file"}))
          /\ decision' =
              IF listing = "dir" THEN "descend"
              ELSE IF listing = "file" THEN "keep"
              ELSE IF follow THEN "descend"
              ELSE "skip"
    /\ phase' = "decided"
    /\ UNCHANGED <<listing, stated, visited, stopped>>

DecideUnknown ==
    /\ phase = "look"
    /\ listing = "unknown"
    /\ statCalled' = StatUnknown
    /\ decision' =
        IF ~StatUnknown THEN "skip"
        ELSE IF stated = "file" /\ SkipUnknownFile THEN "skip"
        ELSE IF stated = "symlink" /\ FollowUnknownSymlink THEN "descend"
        ELSE IF stated = "unknown" /\ KeepUnknownOther THEN "keep"
        ELSE statedClass
    /\ phase' = "decided"
    /\ UNCHANGED <<listing, stated, visited, stopped>>

Count ==
    /\ ~stopped
    /\ IF visited < MaxEntries
       THEN /\ visited' = visited + 1
            /\ UNCHANGED stopped
       ELSE IF AdmitPast /\ visited = MaxEntries
       THEN /\ visited' = visited + 1
            /\ stopped' = TRUE
       ELSE /\ stopped' = TRUE
            /\ UNCHANGED visited
    /\ UNCHANGED <<listing, stated, phase, decision, statCalled>>

Done ==
    /\ phase = "decided"
    /\ stopped
    /\ UNCHANGED vars

Next == DecideKnown \/ DecideUnknown \/ Count \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

WalkFinishes == <>(phase = "decided" /\ stopped)

UnknownDirDescended ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "dir")
        => (decision = "descend" /\ statCalled)

SymlinkNotFollowed ==
    (phase = "decided" /\ listing = "symlink")
        => (decision = "skip" /\ statCalled = FALSE)

UnknownFileKept ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "file")
        => (decision = "keep" /\ statCalled)

UnknownSymlinkSkipped ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "symlink")
        => (decision = "skip" /\ statCalled)

UnknownOtherSkipped ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "unknown")
        => (decision = "skip" /\ statCalled)

KnownNoStat ==
    (phase = "decided" /\ listing \in {"dir", "file"})
        => ~statCalled

VisitBound == visited \in 0..MaxEntries
====
