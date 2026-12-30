/-
  Source: src/fuzz_harness.rs, src/osv.rs, src/pypi.rs, src/version.rs,
  src/easystack.rs, src/manifest.rs, src/patch_apply.rs
  Covers: stays_inside, Scratch::resolve, Scratch::write, fuzz_limit, inputs,
  percent_decode, recorded_file, load_recorded_osv, without_extras,
  marker_names_extra, tokenize, numeric_components, series_ceiling,
  below_next_series, llvm_family_version_rest, remote_patch_filename,
  canonical_spack_version_constraint, guess_patch_level
-/

inductive Part where
  | down
  | up
  | here
  | linkIn
  | linkOut
  deriving DecidableEq, Repr

structure Req where
  nul : Bool
  absolute : Bool
  parts : List Part
  deriving DecidableEq, Repr

def walk (refuseLink : Bool) (depth : Nat) : List Part → Option Nat
  | [] => some depth
  | .down :: rest => walk refuseLink (depth + 1) rest
  | .here :: rest => walk refuseLink depth rest
  | .linkIn :: rest => walk refuseLink (depth + 1) rest
  | .linkOut :: rest => if refuseLink then none else walk refuseLink (depth + 1) rest
  | .up :: rest => if depth = 0 then none else walk refuseLink (depth - 1) rest

def gate (refuseLink : Bool) (r : Req) : Bool :=
  !r.nul && !r.absolute && (walk refuseLink 0 r.parts).isSome

def escapes (depth : Nat) : List Part → Bool
  | [] => false
  | .down :: rest => escapes (depth + 1) rest
  | .here :: rest => escapes depth rest
  | .linkIn :: rest => escapes (depth + 1) rest
  | .linkOut :: _ => true
  | .up :: rest => depth == 0 || escapes (depth - 1) rest

def leaves (r : Req) : Bool :=
  r.nul || r.absolute || escapes 0 r.parts

def hasLeavingLink (parts : List Part) : Bool :=
  parts.any (fun p => p == .linkOut)

def defaultLimit : Nat := 256
def maxLimit : Nat := 1000000

def fuzzLimit (requested : Option Nat) : Nat :=
  match requested with
  | some n => if 1 ≤ n ∧ n ≤ maxLimit then n else defaultLimit
  | none => defaultLimit

def replayInputs (corpus : List Nat) (mutations : List Nat) : List Nat :=
  corpus ++ [0] ++ mutations

inductive Digit where
  | hex
  | plus
  | other
  deriving DecidableEq, Repr

def percentEscape (a b : Digit) : Bool :=
  a == .hex && b == .hex

def recordedFile (r : Req) : Bool :=
  gate true r

structure Spec where
  name : Nat
  extras : Bool
  pin : Option Nat
  deriving DecidableEq, Repr

def withoutExtras (s : Spec) : Spec :=
  { s with extras := false }

inductive Token where
  | extra
  | quotedExtra
  | longer
  deriving DecidableEq, Repr

def markerNamesExtra (tokens : List Token) : Bool :=
  tokens.any (fun t => t == .extra)

inductive Run where
  | small
  | wide
  deriving DecidableEq, Repr

def tokenize (r : Run) : Option Nat :=
  match r with
  | .small => some 1
  | .wide => some 18446744073709551615

inductive Name where
  | file
  | dot
  | dotdot
  | slash
  deriving DecidableEq, Repr

def remotePatchName (n : Name) : Bool :=
  n == .file

inductive Pin where
  | eq
  | eqeq
  deriving DecidableEq, Repr

def spackEquals (p : Pin) : Nat :=
  match p with
  | .eq => 2
  | .eqeq => 2

def probeLevel (r : Req) : Bool :=
  gate true r

/-- Whether a patched path has a `..` component. -/
def climbs (parts : List Part) : Bool :=
  parts.any (fun p => p == .up)

/-- The components a probe opens once each `.` resolves to its directory. -/
def resolved (parts : List Part) : List Part :=
  parts.filter (fun p => p != .here)

/-- The first level from `level` whose remaining components open `target`.
Every component, `.` included, is one strip level. -/
def findStrip (target : List Part) : Nat → List Part → Option Nat
  | _, [] => none
  | level, p :: rest =>
    if resolved (p :: rest) == target then some level
    else findStrip target (level + 1) rest

/-- The level `guess_patch_level` gives when `target` is the file under the root. -/
def stripLevel (parts target : List Part) : Option Nat :=
  if climbs parts then none else findStrip target 0 parts

def maxU64 : Nat := 18446744073709551615

/-- The series component of one digit run.
A run wider than `u64` is `u64::MAX`. -/
def numericComponent (r : Run) : Option Nat :=
  match r with
  | .small => some 1
  | .wide => some maxU64

def numericComponents : List Run → List Nat
  | [] => []
  | r :: rest =>
    match numericComponent r with
    | some n => n :: numericComponents rest
    | none => []

inductive Component where
  | low
  | max
  deriving DecidableEq, Repr

def componentValue : Component → Nat
  | .low => 1
  | .max => maxU64

/-- The successor of a series component, absent at `u64::MAX`. -/
def seriesCeiling (series : Component) : Option Nat :=
  if componentValue series = maxU64 then none else some (componentValue series + 1)

inductive Earlier where
  | before
  | same
  | past
  deriving DecidableEq, Repr

/-- Whether a version stays in the series of `series`.
At `u64::MAX` the series stays open unless an earlier component is past it. -/
def belowNextSeries (earlier : Earlier) (versionAt : Nat) (series : Component) : Bool :=
  match seriesCeiling series with
  | none => earlier != .past
  | some ceiling =>
    match earlier with
    | .before => true
    | .past => false
    | .same => decide (versionAt < ceiling)

/-- Whether a version stays in the series of `series` and below the successor of the nearest earlier component that has one.
`pastEarlierBound` is true when that successor exists and the version is not strictly below it. -/
def openSeriesBelowEarlier (earlier : Earlier) (versionAt : Nat) (series : Component) (pastEarlierBound : Bool) : Bool :=
  match seriesCeiling series with
  | none => !pastEarlierBound && belowNextSeries earlier versionAt series
  | some _ => belowNextSeries earlier versionAt series

inductive Byte where
  | ascii
  | lead
  | cont
  deriving DecidableEq, Repr

def charBoundary : List Byte → Nat → Bool
  | [], 0 => true
  | [], _ + 1 => false
  | .cont :: _, 0 => false
  | _ :: _, 0 => true
  | _ :: rest, n + 1 => charBoundary rest n

/-- The bytes of `label` after `index`, when `index` is a character boundary inside `label`. -/
def familySplit (label : List Byte) (index : Nat) : Option (List Byte) :=
  if label.length ≤ index || !charBoundary label index then none
  else some (label.drop index)
