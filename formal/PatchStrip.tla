---- MODULE PatchStrip ----
\* Source: src/patch_apply.rs
\* Covers: guess_patch_level
EXTENDS Naturals, Sequences, TLC

CONSTANTS DropDot, AllowClimb, LiteralDot, TypeBroken

VARIABLES phase, parts, file, level

vars == <<phase, parts, file, level>>

Names == {"dot", "name", "up"}

Suffix(p, l) == SubSeq(p, l + 1, Len(p))

Climbs(p) == \E i \in 1..Len(p) : p[i] = "up"

HasDot(p) == \E i \in 1..Len(p) : p[i] = "dot"

Counted(p) ==
    IF DropDot
    THEN SelectSeq(p, LAMBDA c : c # "dot")
    ELSE p

Seen(p) ==
    IF AllowClimb
    THEN [i \in 1..Len(Counted(p)) |-> IF Counted(p)[i] = "up" THEN "name" ELSE Counted(p)[i]]
    ELSE Counted(p)

Resolved(p) == SelectSeq(p, LAMBDA c : c # "dot")

FilesystemNames(p, f) ==
    /\ Len(Resolved(p)) > 0
    /\ Resolved(p) = Resolved(f)

ProbeNames(p, f) ==
    IF LiteralDot THEN p = f ELSE FilesystemNames(p, f)

Matches(p, f) ==
    {l \in 0..(Len(Seen(p)) - 1) : ProbeNames(Suffix(Seen(p), l), f)}

Least(s) == CHOOSE l \in s : \A m \in s : l <= m

Strip(p, f) ==
    IF Climbs(p) /\ ~AllowClimb THEN "none"
    ELSE IF Matches(p, f) = {} THEN "none"
    ELSE ToString(Least(Matches(p, f)))

Init ==
    /\ phase = IF TypeBroken THEN "lost" ELSE "start"
    /\ parts \in [1..3 -> Names]
    /\ file \in [1..1 -> {"name"}] \cup [1..2 -> {"name"}]
    /\ level = "unset"

Decide ==
    /\ phase = "start"
    /\ level' = Strip(parts, file)
    /\ phase' = "done"
    /\ UNCHANGED <<parts, file>>

Done ==
    /\ phase \in {"done", "lost"}
    /\ UNCHANGED vars

Next == Decide \/ Done

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"start", "done"}
    /\ parts \in [1..3 -> Names]
    /\ file \in [1..1 -> {"name"}] \cup [1..2 -> {"name"}]
    /\ level \in {"unset", "none", "0", "1", "2"}

DotResolvesHere ==
    (phase = "done" /\ ~Climbs(parts) /\ FilesystemNames(parts, file)) => level = "0"

HonestLevels(p, f) == {l \in 0..(Len(p) - 1) : FilesystemNames(Suffix(p, l), f)}

DotCountsAsStrip ==
    (phase = "done" /\ parts[1] = "dot" /\ ~Climbs(parts)) =>
        IF FilesystemNames(parts, file)
        THEN level = "0"
        ELSE IF HonestLevels(Tail(parts), file) = {}
        THEN level = "none"
        ELSE level = ToString(Least(HonestLevels(Tail(parts), file)) + 1)

ClimbRefused ==
    (phase = "done" /\ Climbs(parts)) => level = "none"
====
