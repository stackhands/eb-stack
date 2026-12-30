import ComparatorChallenges.Model

theorem percent_escape_is_hex (a b : Digit) :
    percentEscape a b = (a == .hex && b == .hex) := by
  cases b <;> cases a <;> decide

theorem pep508_keeps_pin_after_extras (name : Fin 2) (extras : Bool) (pin : Option (Fin 2)) :
    (withoutExtras ⟨name.val, extras, pin.map Fin.val⟩).pin = pin.map Fin.val ∧
    (withoutExtras ⟨name.val, extras, pin.map Fin.val⟩).extras = false := by
  cases pin <;> cases extras <;> decide +revert

theorem pep508_extra_is_marker_name (x y : Token) :
    markerNamesExtra [x, y] = (x == .extra || y == .extra) := by
  cases y <;> cases x <;> decide

theorem long_digits_stay_numeric (r : Run) :
    (tokenize r).isSome = true := by
  cases r <;> decide

theorem remote_patch_name_is_segment (n : Name) :
    remotePatchName n = true → n = .file := by
  cases n <;> decide

theorem spack_double_equals_is_exact (p : Pin) :
    spackEquals p = 2 := by
  cases p <;> decide

theorem wide_components_saturate (a b : Run) :
    numericComponent a = tokenize a ∧ (numericComponents [a, b]).length = 2 := by
  cases b <;> cases a <;> decide

theorem series_ceiling_open_at_u64_max (earlier : Earlier) (versionAt : Fin 3) :
    seriesCeiling .max = none ∧
    belowNextSeries earlier versionAt.val .max = (earlier != .past) ∧
    seriesCeiling .low = some 2 := by
  cases earlier <;> decide +revert

theorem open_series_stays_below_earlier_successor (earlier : Earlier) (versionAt : Fin 3) (pastEarlierBound : Bool) :
    openSeriesBelowEarlier earlier versionAt.val .max pastEarlierBound =
      (!pastEarlierBound && earlier != .past) ∧
    openSeriesBelowEarlier earlier versionAt.val .low pastEarlierBound =
      belowNextSeries earlier versionAt.val .low := by
  cases pastEarlierBound <;> cases earlier <;> decide +revert

theorem family_split_needs_boundary (a b c : Byte) :
    ((familySplit [a, b, c] 1).isSome = true → charBoundary [a, b, c] 1 = true) ∧
    familySplit [.ascii, .ascii, .ascii] 1 = some [.ascii, .ascii] := by
  cases c <;> cases b <;> cases a <;> decide
