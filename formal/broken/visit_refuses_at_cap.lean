def maxEntries : Nat := 400000

def visitAllowed (visited : Nat) : Bool :=
  decide (visited ≤ maxEntries)

theorem visit_refuses_at_cap :
    visitAllowed maxEntries = false := by
  decide
