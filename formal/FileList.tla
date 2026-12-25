---- MODULE FileList ----
\* Models action_of and lstat_called in src/easyconfig_tree.rs.
EXTENDS Naturals

CONSTANTS StatKnown, RecordUnknownDir, DescendUnknownFile, SkipUnknownSymlink,
          FollowOutside, SkipInside, DescendSymlinkFile,
          SkipUnknownOther, FollowUnknownOutside

VARIABLES listing, stated, targetDir, inside, phase, decision, statCalled

vars == <<listing, stated, targetDir, inside, phase, decision, statCalled>>

resolved == IF listing = "unknown" THEN stated ELSE listing

ClassIndex(kind) ==
    CASE kind = "dir" -> 0
      [] kind = "file" -> 1
      [] kind = "symlink" -> 2
      [] OTHER -> 3

Init ==
    /\ listing \in {"dir", "file", "symlink", "unknown"}
    /\ stated \in {"dir", "file", "symlink", "unknown"}
    /\ ClassIndex(listing) \in 0..3
    /\ ClassIndex(stated) \in 0..3
    /\ targetDir \in BOOLEAN
    /\ inside \in BOOLEAN
    /\ phase = "look"
    /\ decision = "pending"
    /\ statCalled = FALSE

Decide ==
    /\ phase = "look"
    /\ statCalled' =
        IF listing = "unknown" /\ stated = "dir" /\ RecordUnknownDir
        THEN FALSE
        ELSE IF listing = "unknown"
        THEN TRUE
        ELSE StatKnown
    /\ decision' =
        IF listing = "unknown" /\ stated = "dir" /\ RecordUnknownDir
        THEN "record"
        ELSE IF listing = "unknown" /\ stated = "file" /\ DescendUnknownFile
        THEN "descend"
        ELSE IF listing = "unknown" /\ stated = "symlink" /\ targetDir /\ inside
                /\ SkipUnknownSymlink
        THEN "record"
        ELSE IF listing = "unknown" /\ stated = "unknown" /\ SkipUnknownOther
        THEN "skip"
        ELSE IF listing = "unknown" /\ stated = "symlink" /\ ~inside /\ targetDir
                /\ FollowUnknownOutside
        THEN "descend"
        ELSE IF listing = "symlink" /\ ~inside /\ targetDir /\ FollowOutside
        THEN "descend"
        ELSE IF listing = "symlink" /\ inside /\ targetDir /\ SkipInside
        THEN "skip"
        ELSE IF listing = "symlink" /\ inside /\ ~targetDir /\ DescendSymlinkFile
        THEN "descend"
        ELSE IF resolved = "symlink" /\ ~inside
        THEN "skip"
        ELSE IF resolved = "dir"
        THEN "descend"
        ELSE IF resolved = "symlink" /\ targetDir
        THEN "descend"
        ELSE "record"
    /\ phase' = "decided"
    /\ UNCHANGED <<listing, stated, targetDir, inside>>

Done ==
    /\ phase = "decided"
    /\ UNCHANGED vars

Next == Decide \/ Done

Spec == Init /\ [][Next]_vars

UnknownDirDescended ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "dir")
        => (decision = "descend" /\ statCalled)

UnknownFileRecorded ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "file")
        => (decision = "record" /\ statCalled)

UnknownSymlinkDirInside ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "symlink"
        /\ targetDir /\ inside)
        => (decision = "descend" /\ statCalled)

UnknownOtherRecorded ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "unknown")
        => (decision = "record" /\ statCalled)

UnknownEscapingSymlinkSkipped ==
    (phase = "decided" /\ listing = "unknown" /\ stated = "symlink" /\ ~inside)
        => (decision = "skip" /\ statCalled)

KnownNeedsNoStat ==
    (phase = "decided" /\ listing \in {"dir", "file", "symlink"})
        => ~statCalled

SymlinkDirInside ==
    (phase = "decided" /\ listing = "symlink" /\ targetDir /\ inside)
        => decision = "descend"

EscapingSymlinkSkipped ==
    (phase = "decided" /\ listing = "symlink" /\ ~inside)
        => decision = "skip"

SymlinkFileInside ==
    (phase = "decided" /\ listing = "symlink" /\ ~targetDir /\ inside)
        => decision = "record"

====
