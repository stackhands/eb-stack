inductive Part where
  | down
  | up
  | here
  | linkIn
  | linkOut
  deriving DecidableEq, Repr

def climbs (parts : List Part) : Bool :=
  parts.any (fun p => p == .up)

def resolved (parts : List Part) : List Part :=
  parts.filter (fun p => p != .here)

def findStrip (target : List Part) : Nat → List Part → Option Nat
  | _, [] => none
  | level, p :: rest =>
    if resolved (p :: rest) == target then some level
    else findStrip target (level + 1) rest

def stripLevel (parts target : List Part) : Option Nat :=
  if climbs parts || parts.any (fun p => p == .here) then none else findStrip target 0 parts

theorem dot_component_is_one_strip_level (rest target : List Part) :
    stripLevel [.here, .down, .down] [.down, .down] = some 0 ∧
    stripLevel [.here, .down, .down, .down] [.down, .down] = some 2 ∧
    stripLevel [.down, .here, .down, .down] [.down, .down] = some 1 ∧
    stripLevel [.here, .down, .up, .down] [.down] = none ∧
    stripLevel (.here :: rest) target =
      if climbs rest then none
      else if resolved rest = target then some 0
      else (stripLevel rest target).map (fun n => n + 1) := by
  refine ⟨by decide, by decide, by decide, by decide, ?_⟩
  have shift : ∀ (xs : List Part) (level : Nat),
      findStrip target (level + 1) xs = (findStrip target level xs).map (· + 1) := by
    intro xs
    induction xs with
    | nil => intro level; rfl
    | cons p xs ih =>
      intro level
      simp only [findStrip]
      split
      · rfl
      · exact ih (level + 1)
  by_cases hclimb : climbs rest = true
  · have hhead : climbs (.here :: rest) = true := by
      simpa [climbs] using hclimb
    simp [stripLevel, hhead, hclimb]
  · have hfalse : climbs rest = false := by simpa using hclimb
    have hhead : climbs (.here :: rest) = false := by
      simpa [climbs] using hfalse
    have hres : resolved (.here :: rest) = resolved rest := by
      simp [resolved, List.filter]
    by_cases heq : resolved rest = target
    · simp [stripLevel, hhead, hfalse, findStrip, hres, heq]
    · have hbeq : (resolved rest == target) = false := by simpa using heq
      simp only [stripLevel, hhead, hfalse, findStrip, hres, hbeq, heq,
        Bool.false_eq_true, ↓reduceIte]
      exact shift rest 0
