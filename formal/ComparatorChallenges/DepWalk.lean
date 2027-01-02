import ComparatorChallenges.DepWalkModel

theorem unknown_dir_descends :
    classOf .unknown .dir = .descend := by
  exact of_decide_eq_true rfl

theorem unknown_file_is_kept :
    classOf .unknown .file = .keep := by
  exact of_decide_eq_true rfl

theorem unknown_symlink_is_skipped :
    classOf .unknown .symlink = .skip := by
  exact of_decide_eq_true rfl

theorem unknown_other_is_skipped :
    classOf .unknown .unknown = .skip := by
  exact of_decide_eq_true rfl

theorem symlink_is_not_followed (stated : Listed) :
    classOf .symlink stated = .skip := by
  cases stated <;> exact of_decide_eq_true rfl

theorem known_dir_ignores_stated (stated : Listed) :
    classOf .dir stated = .descend := by
  cases stated <;> exact of_decide_eq_true rfl

theorem known_file_ignores_stated (stated : Listed) :
    classOf .file stated = .keep := by
  cases stated <;> exact of_decide_eq_true rfl

theorem unknown_needs_stat :
    needsStat .unknown = true := by
  exact of_decide_eq_true rfl

theorem known_needs_no_stat :
    needsStat .dir = false ∧ needsStat .file = false ∧ needsStat .symlink = false := by
  refine ⟨by decide, by decide, by decide⟩

theorem visit_admits_last :
    visitAllowed (maxEntries - 1) = true := by
  exact of_decide_eq_true rfl

theorem visit_refuses_at_cap :
    visitAllowed maxEntries = false := by
  exact of_decide_eq_true rfl
