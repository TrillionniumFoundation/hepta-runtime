#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run every original middleware gate on an explicitly pinned main69 Runtime."""
from pathlib import Path
import types

HERE = Path(__file__).resolve().parent
PATH = HERE / "profile.py"
PROFILE = types.ModuleType("_current_main69_profile")
PROFILE.__file__ = str(PATH)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), PROFILE.__dict__)

if __name__ == "__main__":
    PROFILE.Profile(HERE.parents[1]).namespace()["main"]()
