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
  | Target.other => Solver.highs

def linkedSolver : Target → Solver
  | Target.musl => Solver.microlp
  | Target.other => Solver.microlp

theorem other_links_highs : linkedSolver Target.other = Solver.highs := by
  decide
