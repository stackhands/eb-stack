import ComparatorChallenges.SolverChoiceModel

theorem musl_selects_microlp : solverName Target.musl = Solver.microlp := by
  exact of_decide_eq_true rfl

theorem other_selects_highs : solverName Target.other = Solver.highs := by
  exact of_decide_eq_true rfl

theorem musl_links_microlp : linkedSolver Target.musl = Solver.microlp := by
  exact of_decide_eq_true rfl

theorem other_links_highs : linkedSolver Target.other = Solver.highs := by
  exact of_decide_eq_true rfl

theorem name_is_linked (target : Target) :
    solverName target = linkedSolver target := by
  cases target <;> exact of_decide_eq_true rfl

theorem targets_choose_different_solvers :
    solverName Target.musl ≠ solverName Target.other := by
  exact of_decide_eq_true rfl
