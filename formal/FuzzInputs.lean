import ComparatorChallenges.Model

theorem scratch_gate_stays_inside (nul absolute : Bool) (x y z : Part) :
    gate true ⟨nul, absolute, [x, y, z]⟩ = true → leaves ⟨nul, absolute, [x, y, z]⟩ = false := by
  cases nul <;> cases absolute <;> cases x <;> cases y <;> cases z <;> decide

theorem scratch_gate_refuses_nul (absolute : Bool) (x y z : Part) :
    gate true ⟨true, absolute, [x, y, z]⟩ = false := by
  cases absolute <;> cases x <;> cases y <;> cases z <;> decide

theorem scratch_gate_refuses_absolute (nul : Bool) (x y z : Part) :
    gate true ⟨nul, true, [x, y, z]⟩ = false := by
  cases nul <;> cases x <;> cases y <;> cases z <;> decide

theorem scratch_gate_refuses_leaving_link (x y z : Part) :
    hasLeavingLink [x, y, z] = true → gate true ⟨false, false, [x, y, z]⟩ = false := by
  cases x <;> cases y <;> cases z <;> decide

theorem fuzz_limit_is_bounded (n : Fin 8) :
    1 ≤ fuzzLimit none ∧ fuzzLimit none ≤ maxLimit ∧
    1 ≤ fuzzLimit (some n.val) ∧ fuzzLimit (some n.val) ≤ maxLimit ∧
    fuzzLimit (some (maxLimit + 1 + n.val)) = defaultLimit := by
  revert n; decide

theorem corpus_then_empty_replayed (a b m : Fin 3) :
    replayInputs [a.val, b.val] [m.val] = [a.val, b.val, 0, m.val] ∧ replayInputs [] [] = [0] := by
  revert a b m; decide

theorem percent_escape_is_hex (a b : Digit) :
    percentEscape a b = (a == .hex && b == .hex) := by
  cases a <;> cases b <;> decide

theorem recorded_osv_stays_inside (nul absolute : Bool) (x y z : Part) :
    recordedFile ⟨nul, absolute, [x, y, z]⟩ = true → leaves ⟨nul, absolute, [x, y, z]⟩ = false := by
  cases nul <;> cases absolute <;> cases x <;> cases y <;> cases z <;> decide

theorem pep508_keeps_pin_after_extras (name : Fin 2) (extras : Bool) (pin : Option (Fin 2)) :
    (withoutExtras ⟨name.val, extras, pin.map Fin.val⟩).pin = pin.map Fin.val ∧
    (withoutExtras ⟨name.val, extras, pin.map Fin.val⟩).extras = false := by
  cases name <;> cases extras <;> cases pin <;> decide +revert

theorem pep508_extra_is_marker_name (x y : Token) :
    markerNamesExtra [x, y] = (x == .extra || y == .extra) := by
  cases x <;> cases y <;> decide

theorem long_digits_stay_numeric (r : Run) :
    (tokenize r).isSome = true := by
  cases r <;> decide

theorem remote_patch_name_is_segment (n : Name) :
    remotePatchName n = true → n = .file := by
  cases n <;> decide

theorem spack_double_equals_is_exact (p : Pin) :
    spackEquals p = 2 := by
  cases p <;> decide

theorem patch_level_probe_stays_inside (nul absolute : Bool) (x y z : Part) :
    probeLevel ⟨nul, absolute, [x, y, z]⟩ = true → leaves ⟨nul, absolute, [x, y, z]⟩ = false := by
  cases nul <;> cases absolute <;> cases x <;> cases y <;> cases z <;> decide

theorem wide_components_saturate (a b : Run) :
    numericComponent a = tokenize a ∧ (numericComponents [a, b]).length = 2 := by
  cases a <;> cases b <;> decide

theorem series_ceiling_open_at_u64_max (earlier : Earlier) (versionAt : Fin 3) :
    seriesCeiling .max = none ∧
    belowNextSeries earlier versionAt.val .max = (earlier != .past) ∧
    seriesCeiling .low = some 2 := by
  cases earlier <;> cases versionAt <;> decide +revert

theorem open_series_stays_below_earlier_successor (earlier : Earlier) (versionAt : Fin 3) (pastEarlierBound : Bool) :
    openSeriesBelowEarlier earlier versionAt.val .max pastEarlierBound =
      (!pastEarlierBound && earlier != .past) ∧
    openSeriesBelowEarlier earlier versionAt.val .low pastEarlierBound =
      belowNextSeries earlier versionAt.val .low := by
  cases earlier <;> cases versionAt <;> cases pastEarlierBound <;> decide +revert

theorem family_split_needs_boundary (a b c : Byte) :
    ((familySplit [a, b, c] 1).isSome = true → charBoundary [a, b, c] 1 = true) ∧
    familySplit [.ascii, .ascii, .ascii] 1 = some [.ascii, .ascii] := by
  cases a <;> cases b <;> cases c <;> decide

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
