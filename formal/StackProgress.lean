import ComparatorChallenges.StackProgressModel

theorem each_task_has_one_status (d r f needDone nr nf nb x : Bool) :
    count (status ⟨d, r, f⟩ ⟨needDone, nr, nf⟩ nb x) statuses = 1 ∧
      (chain ⟨d, r, f⟩ ⟨needDone, nr, nf⟩ openMaps x).length = 3 := by
  cases d <;> cases r <;> cases f <;> cases needDone <;> cases nr <;> cases nf <;> cases nb <;> cases x <;> decide

theorem counts_sum_to_the_total (d r f otherDone nr nf x : Bool) :
    counted (chain ⟨d, r, f⟩ ⟨otherDone, nr, nf⟩ openMaps x) = 3 ∧
      counted (chain failedMaps ⟨d, r, f⟩ ⟨otherDone, nr, nf⟩ x) = 3 := by
  cases d <;> cases r <;> cases f <;> cases otherDone <;> cases nr <;> cases nf <;> cases x <;> decide

theorem blocked_is_the_closure_of_failed (r f x : Bool) :
    chain failedMaps openMaps openMaps x = [.failed, .blocked, .blocked] ∧
      (chain failedMaps ⟨false, r, f⟩ openMaps x).getLast? = some .blocked ∧
      (chain failedMaps doneMaps openMaps false).getLast? = some .ready := by
  cases r <;> cases f <;> cases x <;> decide

theorem ready_matches_next (d r f needDone nr nf nb x : Bool) :
    (status ⟨d, r, f⟩ ⟨needDone, nr, nf⟩ nb x == .ready) =
      (isOpen ⟨d, r, f⟩ && !blockedBy ⟨d, r, f⟩ ⟨needDone, nr, nf⟩ nb && needDone && !x) := by
  cases d <;> cases r <;> cases f <;> cases needDone <;> cases nr <;> cases nf <;> cases nb <;> cases x <;> decide

theorem overlapping_maps_take_one_status :
    status ⟨true, true, true⟩ doneMaps false false = .done ∧
      status ⟨false, true, true⟩ doneMaps false false = .running := by
  decide

theorem another_plan_is_refused (g s : Fin 3) :
    (report g s openMaps openMaps openMaps).isSome = (g == s) := by
  revert g s
  decide
