import ComparatorChallenges.SolverChoiceModel

theorem musl_selects_microlp : solverName Target.musl = Solver.microlp := by
  decide

theorem other_selects_highs : solverName Target.other = Solver.highs := by
  decide

theorem musl_links_microlp : linkedSolver Target.musl = Solver.microlp := by
  decide

theorem other_links_highs : linkedSolver Target.other = Solver.highs := by
  decide

theorem name_is_linked (target : Target) :
    solverName target = linkedSolver target := by
  cases target <;> decide

theorem targets_choose_different_solvers :
    solverName Target.musl ≠ solverName Target.other := by
  decide
