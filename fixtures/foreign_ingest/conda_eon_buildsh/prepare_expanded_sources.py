#!/usr/bin/env python3
"""Lay out expanded wrap sources the way Meson would after a fetch.

Abridged stand-in for conda-forge eon-feedstock's helper: an archive
extracted into ``target_directory`` does not get the wrap's ``diff_files``
or ``patch_directory``, so this copies ``subprojects/packagefiles/<name>``
over ``subprojects/<name>``.
"""

import shutil
from pathlib import Path

for name in ("rginstanton",):
    overlay = Path("subprojects/packagefiles") / name
    if overlay.is_dir():
        shutil.copytree(overlay, Path("subprojects") / name, dirs_exist_ok=True)
