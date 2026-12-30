import ComparatorChallenges.Model

theorem recorded_osv_stays_inside (nul absolute : Bool) (x y z : Part) :
    recordedFile ⟨nul, absolute, [x, y, z]⟩ = true → leaves ⟨nul, absolute, [x, y, z]⟩ = false := by
  cases z <;> cases y <;> cases x <;> cases absolute <;> cases nul <;> decide

theorem patch_level_probe_stays_inside (nul absolute : Bool) (x y z : Part) :
    probeLevel ⟨nul, absolute, [x, y, z]⟩ = true → leaves ⟨nul, absolute, [x, y, z]⟩ = false := by
  cases z <;> cases y <;> cases x <;> cases absolute <;> cases nul <;> decide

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
  have succ : ∀ k, findStrip target (k + 1) rest = (findStrip target k rest).map Nat.succ := by
    induction rest with
    | nil => intro k; rfl
    | cons a tail ih =>
      intro k
      simp only [findStrip]
      split
      · rfl
      · exact ih (k + 1)
  have skip : resolved (.here :: rest) = resolved rest := by simp [resolved]
  have safe : climbs (.here :: rest) = climbs rest := by simp [climbs]
  by_cases h : climbs rest = true
  · simp [stripLevel, safe, h]
  · by_cases eq : resolved rest = target
    · simp [stripLevel, safe, h, findStrip, skip, eq]
    · simpa [stripLevel, safe, h, findStrip, skip, eq] using succ 0
