---- MODULE FuzzInputs ----
\* Source: src/fuzz_harness.rs, src/osv.rs, src/pypi.rs, src/version.rs,
\* src/easystack.rs, src/manifest.rs, src/patch_apply.rs
\* Covers: stays_inside, fuzz_limit, inputs, percent_decode, recorded_file,
\* without_extras, marker_names_extra, tokenize, numeric_components,
\* series_ceiling, below_next_series, llvm_family_version_rest,
\* remote_patch_filename, canonical_spack_version_constraint, guess_patch_level
EXTENDS Naturals, Sequences

CONSTANTS Limit, AcceptNul, AcceptAbsolute, AcceptLink, ReplayDrops,
          PlusIsHex, OsvFollowsLink, ExtrasDropPin, MarkerSubstring,
          WideDropped, DotName, TripleEquals, ProbeFollows, TypeBroken,
          KeepUnbounded, WideStops, CeilingWraps, SplitInside

VARIABLES phase, limit, request, accepted, recorded, probed, replayed,
          escape, extras, marker, digits, remote, spack, ceiling, earlier,
          family

vars == <<phase, limit, request, accepted, recorded, probed, replayed,
          escape, extras, marker, digits, remote, spack, ceiling, earlier,
          family>>

Parts == {"down", "up", "linkIn", "linkOut"}
Requests == [nul : BOOLEAN, absolute : BOOLEAN, parts : [1..2 -> Parts]]

Walk(parts, refuseLink) ==
    LET Step(st, p) ==
            IF ~st.ok THEN st
            ELSE IF p = "down" \/ p = "linkIn" THEN [ok |-> TRUE, depth |-> st.depth + 1]
            ELSE IF p = "linkOut" THEN
                IF refuseLink THEN [ok |-> FALSE, depth |-> st.depth]
                ELSE [ok |-> TRUE, depth |-> st.depth + 1]
            ELSE IF st.depth = 0 THEN [ok |-> FALSE, depth |-> 0]
            ELSE [ok |-> TRUE, depth |-> st.depth - 1]
    IN Step(Step([ok |-> TRUE, depth |-> 0], parts[1]), parts[2]).ok

Leaves(r) ==
    \/ r.nul
    \/ r.absolute
    \/ ~Walk(r.parts, TRUE)

Gate(r) ==
    /\ (AcceptNul \/ ~r.nul)
    /\ (AcceptAbsolute \/ ~r.absolute)
    /\ Walk(r.parts, ~AcceptLink)

BoundedLimit == IF KeepUnbounded THEN Limit
                ELSE IF Limit >= 1 /\ Limit =< 1000000 THEN Limit ELSE 256

Init ==
    /\ phase = IF TypeBroken THEN "lost" ELSE "start"
    /\ limit = BoundedLimit
    /\ request \in Requests
    /\ accepted = FALSE
    /\ recorded = FALSE
    /\ probed = FALSE
    /\ replayed = <<>>
    /\ escape \in {"hex", "plus"}
    /\ extras \in BOOLEAN
    /\ marker \in {"extra", "quoted", "longer"}
    /\ digits \in {"small", "wide"}
    /\ remote \in {"file", "dotdot"}
    /\ spack \in {"eq", "eqeq"}
    /\ ceiling \in {"low", "max"}
    /\ earlier \in {"before", "same", "past"}
    /\ family \in {"boundary", "inside"}

Open ==
    /\ phase = "start"
    /\ accepted' = Gate(request)
    /\ recorded' = (IF OsvFollowsLink THEN Walk(request.parts, FALSE) /\ ~request.nul /\ ~request.absolute ELSE Gate(request))
    /\ probed' = (IF ProbeFollows THEN Walk(request.parts, FALSE) /\ ~request.nul /\ ~request.absolute ELSE Gate(request))
    /\ phase' = "opened"
    /\ UNCHANGED <<limit, request, replayed, escape, extras, marker, digits, remote, spack, ceiling, earlier, family>>

Replay ==
    /\ phase = "opened"
    /\ replayed' = (IF ReplayDrops THEN <<1, 2>> ELSE <<1, 2, 0>>)
    /\ phase' = "done"
    /\ UNCHANGED <<limit, request, accepted, recorded, probed, escape, extras, marker, digits, remote, spack, ceiling, earlier, family>>

Done ==
    /\ phase \in {"done", "lost"}
    /\ UNCHANGED vars

Next == Open \/ Replay \/ Done

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"start", "opened", "done"}
    /\ request \in Requests
    /\ accepted \in BOOLEAN
    /\ recorded \in BOOLEAN
    /\ probed \in BOOLEAN
    /\ limit \in Nat
    /\ replayed \in Seq(Nat)
    /\ escape \in {"hex", "plus"}
    /\ extras \in BOOLEAN
    /\ marker \in {"extra", "quoted", "longer"}
    /\ digits \in {"small", "wide"}
    /\ remote \in {"file", "dotdot"}
    /\ spack \in {"eq", "eqeq"}
    /\ ceiling \in {"low", "max"}
    /\ earlier \in {"before", "same", "past"}
    /\ family \in {"boundary", "inside"}

GateStaysInside == accepted => ~Leaves(request)

GateRefusesNul == request.nul => ~accepted

GateRefusesAbsolute == request.absolute => ~accepted

GateRefusesLeavingLink ==
    (request.parts[1] = "linkOut" \/ request.parts[2] = "linkOut") => ~accepted

LimitBounded == limit >= 1 /\ limit =< 1000000

CorpusReplayed == phase = "done" => replayed = <<1, 2, 0>>

PercentEscapeHex ==
    (IF PlusIsHex THEN escape \in {"hex", "plus"} ELSE escape = "hex") => escape = "hex"

RecordedOsvInside == recorded => ~Leaves(request)

ExtrasKeepPin == (IF ExtrasDropPin /\ extras THEN "none" ELSE "pin") = "pin"

ExtraIsMarkerName ==
    (IF MarkerSubstring THEN marker # "longer" ELSE marker = "extra") => marker = "extra"

LongDigitsNumeric ==
    (IF WideDropped /\ digits = "wide" THEN "dropped" ELSE "number") = "number"

RemotePatchSegment ==
    (IF DotName THEN remote \in {"file", "dotdot"} ELSE remote = "file") => remote = "file"

SpackDoubleEqualsExact ==
    (IF TripleEquals /\ spack = "eqeq" THEN 3 ELSE 2) = 2

PatchProbeInside == probed => ~Leaves(request)

MaxU64 == "u64max"

TokenDigits == IF digits = "wide" THEN MaxU64 ELSE 1

SeriesDigits == IF WideStops /\ digits = "wide" THEN "stop" ELSE TokenDigits

SeriesDigitsSaturate == SeriesDigits = TokenDigits

SeriesCeiling ==
    IF ceiling = "max"
    THEN IF CeilingWraps THEN "wrapped" ELSE "open"
    ELSE "successor"

BelowNextSeries ==
    IF SeriesCeiling = "open"
    THEN earlier # "past"
    ELSE IF earlier = "before" THEN TRUE
    ELSE IF earlier = "past" THEN FALSE
    ELSE SeriesCeiling = "successor"

SeriesCeilingOpen ==
    /\ (ceiling = "max" => SeriesCeiling = "open")
    /\ (ceiling = "max" => BelowNextSeries = (earlier # "past"))

FamilySplit == IF family = "inside" /\ ~SplitInside THEN "none" ELSE "split"

FamilySplitOnBoundary ==
    /\ (FamilySplit = "split" => family # "inside")
    /\ (family = "boundary" => FamilySplit = "split")
====
