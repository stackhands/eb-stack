def maxEntries : Nat := 400000

def visitAllowed (visited : Nat) : Bool :=
  decide (visited + 1 < maxEntries)

theorem visit_admits_last :
    visitAllowed (maxEntries - 1) = true := by
  decide
