import ComparatorChallenges.Model

theorem scratch_gate_stays_inside (nul absolute : Bool) (x y z : Part) :
    gate true ⟨nul, absolute, [x, y, z]⟩ = true → leaves ⟨nul, absolute, [x, y, z]⟩ = false := by
  sorry

theorem scratch_gate_refuses_nul (absolute : Bool) (x y z : Part) :
    gate true ⟨true, absolute, [x, y, z]⟩ = false := by
  sorry

theorem scratch_gate_refuses_absolute (nul : Bool) (x y z : Part) :
    gate true ⟨nul, true, [x, y, z]⟩ = false := by
  sorry

theorem scratch_gate_refuses_leaving_link (x y z : Part) :
    hasLeavingLink [x, y, z] = true → gate true ⟨false, false, [x, y, z]⟩ = false := by
  sorry
