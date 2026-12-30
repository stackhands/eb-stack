import ComparatorChallenges.ScheduleRetryModel

theorem failed_task_returns_to_ready :
    (retry { state := .failed, retries := 0 }).1 = .returned ∧
      (retry { state := .failed, retries := 0 }).2.state = .open ∧
      (retry { state := .failed, retries := 0 }).2.retries = 1 := by
  refine ⟨by decide, by decide, by decide⟩

theorem done_task_is_refused :
    retry { state := .done, retries := 0 } = (.refused, { state := .done, retries := 0 }) := by
  exact of_decide_eq_true rfl

theorem held_task_is_refused :
    retry { state := .held, retries := 0 } = (.refused, { state := .held, retries := 0 }) := by
  exact of_decide_eq_true rfl

theorem open_task_is_refused :
    retry { state := .open, retries := 0 } = (.refused, { state := .open, retries := 0 }) := by
  exact of_decide_eq_true rfl

theorem unknown_task_is_refused :
    retry { state := .unknown, retries := 0 } = (.refused, { state := .unknown, retries := 0 }) := by
  exact of_decide_eq_true rfl

theorem retry_counts_the_return :
    (retry { state := .failed, retries := 1 }).2.retries = 2 := by
  exact of_decide_eq_true rfl

theorem refused_retry_keeps_the_count :
    (retry { state := .done, retries := 1 }).2.retries = 1 ∧
      (retry { state := .held, retries := 1 }).2.retries = 1 ∧
      (retry { state := .open, retries := 1 }).2.retries = 1 ∧
      (retry { state := .unknown, retries := 1 }).2.retries = 1 := by
  refine ⟨by decide, by decide, by decide, by decide⟩

theorem failed_membership_returns :
    classify { known := true, done := false, held := false, failed := true, retries := 0 } = .returned ∧
      retryFlags { known := true, done := false, held := false, failed := true, retries := 0 } =
        (.returned, { known := true, done := false, held := false, failed := false, retries := 1 }) := by
  refine ⟨by decide, by decide⟩

theorem unknown_and_failed_is_refused :
    classify { known := false, done := false, held := false, failed := true, retries := 1 } = .unknown ∧
      retryFlags { known := false, done := false, held := false, failed := true, retries := 1 } =
        (.refused, { known := false, done := false, held := false, failed := true, retries := 1 }) := by
  refine ⟨by decide, by decide⟩

theorem done_and_held_stays_done :
    classify { known := true, done := true, held := true, failed := true, retries := 4 } = .done ∧
      retryFlags { known := true, done := true, held := true, failed := true, retries := 4 } =
        (.refused, { known := true, done := true, held := true, failed := true, retries := 4 }) := by
  refine ⟨by decide, by decide⟩

theorem held_and_failed_stays_held :
    classify { known := true, done := false, held := true, failed := true, retries := 4 } = .held ∧
      retryFlags { known := true, done := false, held := true, failed := true, retries := 4 } =
        (.refused, { known := true, done := false, held := true, failed := true, retries := 4 }) := by
  refine ⟨by decide, by decide⟩

theorem retry_count_saturates :
    (retry { state := .failed, retries := retryLimit }).1 = .returned ∧
      (retry { state := .failed, retries := retryLimit }).2.state = .open ∧
      (retry { state := .failed, retries := retryLimit }).2.retries = retryLimit := by
  refine ⟨by decide, by decide, by decide⟩
