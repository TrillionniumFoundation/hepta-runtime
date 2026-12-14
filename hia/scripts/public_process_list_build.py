# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Append the fixed native process inventory owner to the full public graph."""
from pathlib import Path
import hashlib
import types

PREFIX = {"bytes": 1101463, "sha256":
          "6875595dad31d2b63cb0be20d07d3abda82c055b40d1256721a1e444cb2155f3"}


def extend_adapter(root, previous):
    root = Path(root).resolve(strict=True)
    path = root / "authoring/public_process_v1/author_integration.py"
    module = types.ModuleType("public_process_list_prefix_author")
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    current, proof = module.derive(root, previous.encode())
    actual = {"bytes": len(current), "sha256": hashlib.sha256(current).hexdigest()}
    if (actual != PREFIX or proof["assembled_source"] != actual
            or proof["whole_previous_public_prefix_inverse_exact"] is not True
            or proof["global_slots"] != list(range(128, 135))
            or proof["gateway_children"] != [130, 11, 129]):
        raise ValueError("complete native process_list prefix derivation differs")
    return current.decode()
