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
  | Target.musl => Solver.highs
  | Target.other => Solver.highs

theorem name_is_linked (target : Target) :
    solverName target = linkedSolver target := by
  cases target <;> decide
