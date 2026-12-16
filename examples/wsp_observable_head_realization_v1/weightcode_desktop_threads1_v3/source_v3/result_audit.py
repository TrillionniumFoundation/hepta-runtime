# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read only the original result JSON; never re-evaluate an example."""
from __future__ import annotations

from pathlib import Path
import math
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, pin, read_json, require

PARENT = "9cee872c639d5d419cf759c9cff80ec86462b5533fdb64252220efd0a93126bc"
CHILD = "6c9bc3bdaf347dfb6c868a71f17506bea58ab51f82707f236692604dc34198a0"
PROGRAM = "b003c6b9e7a03a3d367633b600cb2ca8cac11cde428ea12b55bdc60362fc5320"
TEST = "32f4aea890601a2193db6b704c3475fe3408812b391f79a455f1e9a15d6c393a"
EXPERIENCE = "9806cdd3425e394089f2083f147c6a3957e97e54fac2923dee346838f3504255"


def audit(paper_out=None):
    paper_out = ROOT / "paper_out" if paper_out is None else Path(paper_out)
    candidates = list((paper_out / "runs").glob("*/result.json"))
    require(len(candidates) == 1, "expected exactly one original final result")
    path = candidates[0]
    r = read_json(path)
    replay, new, old = r["replay"], r["new"], r["old"]
    checks = []

    def check(name, observed, expected):
        ok = type(observed) is type(expected) and observed == expected
        checks.append({"name": name, "observed": observed, "expected": expected, "pass": ok})

    def close(name, observed, expected, tolerance=1e-12):
        ok = isinstance(observed, (float, int)) and not isinstance(observed, bool)
        ok = ok and math.isfinite(observed) and abs(observed - expected) <= tolerance
        checks.append({"name": name, "observed": observed, "expected": expected,
                       "absolute_tolerance": tolerance, "pass": bool(ok)})

    for name, actual, expected in [
        ("example", r["example"], "scan"), ("instance", r["instance_id"], "ncc5c260f"),
        ("session", r["session_id"], "s9be29c2c302e4daa"), ("test", r["test_sha256"], TEST),
        ("weights", r["n_weights"], 803975), ("program", replay["program_sha256"], PROGRAM),
        ("child", replay["child_sha256"], CHILD), ("child_record", replay["child_sha256_of_record"], CHILD),
        ("experience", replay["experience_content_sha256"], EXPERIENCE),
        ("exact", replay["exact"], True), ("changed", replay["n_changed"], 257),
        ("changed_record", replay["n_changed_of_record"], 257), ("limits_source", replay["limits_source"], "session.json"),
        ("new_n", new["n"], 2568), ("new_fixed", new["fixed"], 2563), ("new_broken", new["broken"], 0),
        ("old_n", old["n"], 1000), ("matches_paper", r["matches_paper"], True)]:
        check(name, actual, expected)
    close("new_base", new["em_base"], 0.0)
    close("new_child", new["em_child"], 2563 / 2568)
    close("old_base", old["em_base"], 996 / 1000)
    close("old_child", old["em_child"], 996 / 1000)
    close("gain_points", r["gain_points"], 99.80529595015575, 1e-9)
    close("clean_points", r["clean_points"], 0.0, 1e-9)
    require(type(old["fixed"]) is int and type(old["broken"]) is int, "old transition counts not integers")
    check("old_fixed_minus_broken", old["fixed"] - old["broken"], 0)
    session = read_json(paper_out / "downloads" / "hf" / "records" / "sessions" /
                        "s9be29c2c302e4daa" / "session.json")
    check("actual_limits", session["limits"], {"max_changed_frac": 0.2, "max_edit_frac": None,
          "max_file_bytes": 67108864, "max_ops": 70, "max_rank": 8, "max_rel_frob": None, "rel_frob_min_ndim": 2})
    original_run = read_json(paper_out / "downloads" / "hf" / "records" / "sessions" /
                             "s9be29c2c302e4daa" / "run.json")
    check("parent_record", original_run["instance"]["params_sha256"], PARENT)
    return {"status": "PASS_PUBLISHED_PROGRAM_NUMERICAL_REPLAY" if all(x["pass"] for x in checks) else "MISMATCH",
            "source": {"path": str(path), **pin(path)}, "checks": checks,
            "old_fixed": old["fixed"], "old_broken": old["broken"], "runner_original": replay["runner"],
            "new_array_decodes": 0, "new_forward_calls": 0,
            "scope": "Published historical program and exposed fixed test; not fresh holdout or LLM synthesis."}
