import ComparatorChallenges.DepWalkModel

theorem unknown_dir_descends :
    classOf .unknown .dir = .descend := by
  decide

theorem unknown_file_is_kept :
    classOf .unknown .file = .keep := by
  decide

theorem unknown_symlink_is_skipped :
    classOf .unknown .symlink = .skip := by
  decide

theorem unknown_other_is_skipped :
    classOf .unknown .unknown = .skip := by
  decide

theorem symlink_is_not_followed (stated : Listed) :
    classOf .symlink stated = .skip := by
  cases stated <;> decide

theorem known_dir_ignores_stated (stated : Listed) :
    classOf .dir stated = .descend := by
  cases stated <;> decide

theorem known_file_ignores_stated (stated : Listed) :
    classOf .file stated = .keep := by
  cases stated <;> decide

theorem unknown_needs_stat :
    needsStat .unknown = true := by
  decide

theorem known_needs_no_stat :
    needsStat .dir = false ∧ needsStat .file = false ∧ needsStat .symlink = false := by
  decide

theorem visit_admits_last :
    visitAllowed (maxEntries - 1) = true := by
  decide

theorem visit_refuses_at_cap :
    visitAllowed maxEntries = false := by
  decide
