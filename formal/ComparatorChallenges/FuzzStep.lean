import ComparatorChallenges.Model

theorem fuzz_limit_is_bounded (n : Fin 8) :
    1 ≤ fuzzLimit none ∧ fuzzLimit none ≤ maxLimit ∧
    1 ≤ fuzzLimit (some n.val) ∧ fuzzLimit (some n.val) ≤ maxLimit ∧
    fuzzLimit (some (maxLimit + 1 + n.val)) = defaultLimit := by
  decide +revert

theorem corpus_then_empty_replayed (a b m : Fin 3) :
    replayInputs [a.val, b.val] [m.val] = [a.val, b.val, 0, m.val] ∧ replayInputs [] [] = [0] := by
  decide +revert
