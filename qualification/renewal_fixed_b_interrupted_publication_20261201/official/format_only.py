# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One official source-format pass; no compilation, tests or model execution."""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent.parent


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main(output):
    start = time.monotonic()
    resource.setrlimit(resource.RLIMIT_CPU, (120, 125))
    output = Path(output)
    output.mkdir(mode=0o700, exist_ok=False)
    result = dict(schema="hepta.publication-barrier.format-only.v1", complete=False,
        source_commit=os.environ["EXPECTED_SOURCE"], commands=[], compiler_calls=0,
        controls=0, originals=0, models=0, DP=0, retries=0)
    try:
        plan = json.loads((HERE / "CONTROL_PLAN.json").read_bytes())
        if plan["status"] != "DRAFT_READY_FOR_ONE_FORMAT_ONLY" or os.environ.get("GITHUB_RUN_ATTEMPT") != "1":
            raise ValueError("format-only source gate, not qualification")
        allowed = set(plan["format_allowed_files"])
        before = {}
        for name, expected in plan["source_files"].items():
            raw = (ROOT / name).read_bytes()
            if pin(raw) != expected:
                raise ValueError("complete formatter input pin: " + name)
            before[name] = raw
        commands = [("head", ["git", "rev-parse", "HEAD"], 10),
            ("toolchain", ["rustup", "toolchain", "install", "1.95.0", "--profile", "minimal", "--component", "rustfmt"], 180),
            ("rustfmt_version", ["rustfmt", "+1.95.0", "--version"], 10),
            ("format", ["cargo", "+1.95.0", "fmt", "--all"], 120),
            ("changed", ["git", "diff", "--name-only", "-z"], 10),
            ("diff", ["git", "diff", "--no-ext-diff"], 10)]
        for name, argv, cap in commands:
            remaining = 240 - (time.monotonic() - start)
            if remaining <= 0:
                raise TimeoutError("format-only cumulative wall")
            row = dict(name=name, argv=argv, started=True)
            result["commands"].append(row)
            with (output / (name + ".stdout")).open("xb") as stdout, (output / (name + ".stderr")).open("xb") as stderr:
                at = time.monotonic()
                before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
                returned = subprocess.run(argv, cwd=ROOT, stdout=stdout, stderr=stderr,
                    timeout=min(cap, remaining), check=False)
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                row.update(returncode=returned.returncode, wall=time.monotonic() - at,
                    waited_cpu=after.ru_utime + after.ru_stime - before_cpu.ru_utime - before_cpu.ru_stime)
            if returned.returncode != 0:
                raise RuntimeError("formatter command failed: " + name)
            if name == "head" and (output / "head.stdout").read_text().strip() != result["source_commit"]:
                raise ValueError("official checkout mismatch")
        changed = set(filter(None, (output / "changed.stdout").read_text().split("\0")))
        if not changed <= allowed:
            raise ValueError("formatter changed unapproved sources: " + repr(sorted(changed - allowed)))
        inventory = {}
        for name in sorted(allowed):
            raw = (ROOT / name).read_bytes()
            destination = output / "files" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
            inventory[name] = pin(raw)
        result.update(changed=sorted(changed), files=inventory,
            token_changes_for_review=[name for name in changed if before[name].split() != (ROOT / name).read_bytes().split()],
            complete=True)
    except BaseException:
        result["error"] = traceback.format_exc()
    own, child = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    total = own.ru_utime + own.ru_stime + child.ru_utime + child.ru_stime
    result.update(inclusive_cpu_seconds=total, wall_seconds_before_final_receipt=time.monotonic() - start,
        cleanup_authority="Official job cleanup; no original/private writers. On timeout cleanup is not certified by this source formatter.",
        tail="Receipt and official uploader/cleanup tail not measured here")
    if total > 120 or time.monotonic() - start > 240:
        result["complete"] = False
    (output / "RESULT.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
