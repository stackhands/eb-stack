/-
  Source: src/schedule.rs, Cargo.toml
  Covers: solver_name, good_lp
-/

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
  | Target.other => Solver.highs
