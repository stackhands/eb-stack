inductive Target where
  | musl
  | other
  deriving DecidableEq, Repr

inductive Solver where
  | highs
  | microlp
  deriving DecidableEq, Repr

def solverName : Target → Solver
  | Target.musl => Solver.microlp
  | Target.other => Solver.microlp

def linkedSolver : Target → Solver
  | Target.musl => Solver.microlp
  | Target.other => Solver.highs

theorem other_selects_highs : solverName Target.other = Solver.highs := by
  decide
