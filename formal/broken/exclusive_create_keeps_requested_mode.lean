def createdMode (requested : Nat) (privateDefault : Bool) : Nat :=
  if privateDefault then requested else 384

theorem exclusive_create_keeps_requested_mode :
    createdMode 438 false = 438 := by decide
