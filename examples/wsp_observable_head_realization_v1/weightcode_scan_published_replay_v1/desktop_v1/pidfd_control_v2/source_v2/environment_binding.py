# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read-only installed-runtime binding; imports NumPy metadata, never a model."""
from __future__ import annotations

import contextlib
import importlib.metadata
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import resource
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import HERE, ROOT, pin, python_identity, read_json, require, save_new, verify_asset_receipt, verify_package


def closure(root):
    rows, total = [], 0
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            rows.append({"path": name, "kind": "symlink", "target": os.readlink(path)})
        elif path.is_file():
            item = pin(path, 256 << 20)
            total += item["bytes"]
            require(total <= 768 << 20 and len(rows) < 20000, "installed runtime exceeds closure cap")
            rows.append({"path": name, "kind": "regular", **item})
    return {"files": rows, "total_bytes": total}


def main():
    started = time.monotonic()
    package = verify_package()
    image = python_identity()
    require(Path(sys.prefix).resolve() == (ROOT / "venv").resolve(), "use the new isolated project venv")
    require(sys.prefix != sys.base_prefix, "shared/base interpreter is not the isolated runtime")
    require(sys.dont_write_bytecode, "metadata binding requires PYTHONDONTWRITEBYTECODE=1")
    asset = verify_asset_receipt()
    setup_path = ROOT / "setup_v1" / "SETUP_RECEIPT.json"
    setup = read_json(setup_path)
    require(setup["status"] == "ISOLATED_SETUP_COMPLETE_METADATA_BINDING_PENDING"
            and setup["returncode"] == 0 and setup["cleanup"]["all_children_reaped"], "setup not complete")
    require(importlib.metadata.version("numpy") == "2.5.4", "NumPy is not the pinned lock version")
    require(importlib.metadata.version("weightcode") == "0.0.1", "installed project metadata differs")
    origin = importlib.util.find_spec("weightcode.application.cli").origin
    require(Path(origin).resolve() == (ROOT / "upstream" / "weightcode" / "application" / "cli.py").resolve(),
            "editable console resolves outside the fixed official source")
    import numpy as np
    require(np.__version__ == "2.5.4", "imported NumPy differs from distribution metadata")
    require(Path(np.__file__).resolve().is_relative_to((ROOT / "venv").resolve()), "NumPy came from shared environment")
    with contextlib.redirect_stdout(io.StringIO()) as captured:
        np.show_config()
    require((ROOT / "venv" / "bin" / "weightcode").is_file(), "official console entry missing")
    distributions = sorted(
        [{"name": x.metadata.get("Name"), "version": x.version} for x in importlib.metadata.distributions()],
        key=lambda x: (str(x["name"]), x["version"]))
    binding = {"schema": "hepta.weightcode_scan.installed_runtime_v1", "status": "METADATA_ONLY",
               "package_seal": package, "assets": asset, "setup_receipt": pin(setup_path), "python": image,
               "venv": str(ROOT / "venv"), "console": pin(ROOT / "venv" / "bin" / "weightcode"),
               "numpy_version": np.__version__, "numpy_location": np.__file__,
               "numpy_build_config": captured.getvalue(), "distributions": distributions,
               "platform": platform.platform(), "machine": platform.machine(),
               "libc": platform.libc_ver(), "affinity_observed": sorted(os.sched_getaffinity(0)),
               "rlimits": {name: list(resource.getrlimit(getattr(resource, name)))
                           for name in ("RLIMIT_AS", "RLIMIT_CPU", "RLIMIT_FSIZE", "RLIMIT_CORE")},
               "environment_closure": closure(ROOT / "venv"), "metadata_wall_seconds": time.monotonic() - started,
               "forward_calls": 0, "model_arrays_opened": 0, "program_calls": 0, "optimizer_calls": 0,
               "note": "A runtime byte binding, not proof that all OS or BLAS arithmetic matches historical hardware."}
    save_new(ROOT / "ENVIRONMENT_BINDING.json", binding)
    print(json.dumps({"status": binding["status"], "binding": pin(ROOT / "ENVIRONMENT_BINDING.json"),
                      "numpy": np.__version__, "forward_calls": 0}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
