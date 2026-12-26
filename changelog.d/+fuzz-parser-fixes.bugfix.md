Recorded OSV files and the patch level probe stay inside their directory.
A percent escape in a package URL takes only hexadecimal digits.
A PEP 508 requirement keeps its pin after an extras list, and only the `extra` marker skips it.
A version digit run past `u64` is `u64::MAX`, the number `tokenize` keeps.
A caret, tilde, compatible release or star series at `u64::MAX` stays open above the floor.
That open series stays below the successor of the nearest earlier component that has one, walking past earlier components that are also `u64::MAX`.
A later numeric field of a version inside that series is kept.
A toolchain family label is split only on a character boundary.
A remote patch name is one file segment, and a Spack `==` pin stays exact.
A digit-free Spack star is any version, and the plan stores no constraint for it.
