import ComparatorChallenges.Model

theorem recorded_osv_stays_inside (nul absolute : Bool) (x y z : Part) :
    recordedFile ⟨nul, absolute, [x, y, z]⟩ = true → leaves ⟨nul, absolute, [x, y, z]⟩ = false := by
  sorry

theorem patch_level_probe_stays_inside (nul absolute : Bool) (x y z : Part) :
    probeLevel ⟨nul, absolute, [x, y, z]⟩ = true → leaves ⟨nul, absolute, [x, y, z]⟩ = false := by
  sorry

theorem dot_component_is_one_strip_level (rest target : List Part) :
    stripLevel [.here, .down, .down] [.down, .down] = some 0 ∧
    stripLevel [.here, .down, .down, .down] [.down, .down] = some 2 ∧
    stripLevel [.down, .here, .down, .down] [.down, .down] = some 1 ∧
    stripLevel [.here, .down, .up, .down] [.down] = none ∧
    stripLevel (.here :: rest) target =
      if climbs rest then none
      else if resolved rest = target then some 0
      else (stripLevel rest target).map (fun n => n + 1) := by
  sorry
