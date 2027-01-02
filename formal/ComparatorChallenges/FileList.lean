import ComparatorChallenges.FileListModel

theorem unknown_dir_is_descended (targetDir inside : Bool) :
    actionOf .unknown .dir targetDir inside = .descend ∧ lstatCalled .unknown = true := by
  cases inside <;> cases targetDir <;> decide

theorem unknown_file_is_recorded (targetDir inside : Bool) :
    actionOf .unknown .file targetDir inside = .record ∧ lstatCalled .unknown = true := by
  cases inside <;> cases targetDir <;> decide

theorem unknown_symlink_dir_inside_is_descended :
    actionOf .unknown .symlink true true = .descend ∧ lstatCalled .unknown = true := by
  refine ⟨by decide, by decide⟩

theorem unknown_other_is_recorded (targetDir inside : Bool) :
    actionOf .unknown .unknown targetDir inside = .record ∧ lstatCalled .unknown = true := by
  cases inside <;> cases targetDir <;> decide

theorem unknown_escaping_symlink_is_skipped (targetDir : Bool) :
    actionOf .unknown .symlink targetDir false = .skip ∧ lstatCalled .unknown = true := by
  cases targetDir <;> refine ⟨by decide, by decide⟩

theorem known_listing_needs_no_lstat :
    lstatCalled .dir = false ∧ lstatCalled .file = false ∧ lstatCalled .symlink = false := by
  refine ⟨by decide, by decide, by decide⟩

theorem symlink_dir_inside_is_descended (stated : Listed) :
    actionOf .symlink stated true true = .descend ∧ lstatCalled .symlink = false := by
  cases stated <;> refine ⟨by decide, by decide⟩

theorem escaping_symlink_is_skipped (stated : Listed) (targetDir : Bool) :
    actionOf .symlink stated targetDir false = .skip ∧ lstatCalled .symlink = false := by
  cases targetDir <;> cases stated <;> decide

theorem symlink_file_inside_is_recorded (stated : Listed) :
    actionOf .symlink stated false true = .record ∧ lstatCalled .symlink = false := by
  cases stated <;> refine ⟨by decide, by decide⟩
