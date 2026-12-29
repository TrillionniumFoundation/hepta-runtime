#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare original and current Worker sources, compilers, images and public tool records."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time

inventory = runpy.run_path(str(Path(__file__).with_name("check_hia_worker_role_inventory.py")))
require, ordinary, digest = (inventory[k] for k in ("require", "ordinary", "digest"))
CATALOG = "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
AUTHORITY = "docs/HIA_NATIVE_SOURCE_AUTHORITY.json"


def catalog(root):
    entries = json.loads(ordinary(root / CATALOG))["tools"]
    tools = {row["name"]: row for row in entries}
    require(len(tools) == len(entries), "repeated catalog tool")
    return tools


def count(rows):
    return dict(Counter(r["status"] for r in rows))


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    started = time.monotonic()
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("archive", "current", "builder", "current-compiler", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--jobs", type=int, choices=(1, 2, 3, 4), default=2)
    args = parser.parse_args()
    before = inventory["check"](args)
    out = args.output
    require(out.is_absolute() and not out.exists() and out.resolve() == out and
            not any(out.is_relative_to(p) for p in (args.archive, args.current)), "new output required")
    out.mkdir(mode=0o700)
    sys.path.insert(0, str(args.archive))
    from tools.hia_worker_protocol_model import worker_model
    from tools.build_hia_json_preflight import current_sources
    from tools.generate_hia_worker_install_owner import STAGES
    from tools.hia_worker_protocols import recipe_path
    model = worker_model(args.archive, args.archive / AUTHORITY)
    files = current_sources()
    require(set(files) == set(model["native_source_authority"]["paths"]), "archive has two source domains")
    old, new = catalog(args.archive), catalog(args.current)
    tools = dict(archived=len(old), current=len(new), added=sorted(new.keys() - old.keys()),
                 removed=sorted(old.keys() - new.keys()), same=sorted(k for k in old.keys() & new.keys()
                                                                    if old[k] == new[k]),
                 changed=sorted(k for k in old.keys() & new.keys() if old[k] != new[k]))
    rows = {}
    for path, old_digest in files.items():
        current = args.current / path
        raw = ordinary(current, 16 << 20) if current.is_file() else None
        pin = digest(raw) if raw is not None else None
        status = "missing" if pin is None else "same" if old_digest == pin else "changed"
        rows[path] = dict(path=path, archive=old_digest, current=pin, status=status)

    def compile_image(program, source, *, measure=False):
        child = subprocess.run(program, input=source, cwd=out, env={"PATH": ""}, capture_output=True, timeout=120)
        if measure and child.returncode:
            again = subprocess.run(program, input=source, cwd=out, env={"PATH": ""}, capture_output=True, timeout=120)
            require(child.returncode == again.returncode and child.stdout == again.stdout and
                    child.stderr == again.stderr, "inconsistent compiler refusal")
            return dict(exit=child.returncode, stdout_bytes=len(child.stdout), stderr_bytes=len(child.stderr),
                        stderr_sha256=digest(child.stderr), repeated=True)
        require(child.returncode == 0 and not child.stderr and child.stdout, "native compilation refused")
        return child.stdout

    selfhost = "examples/hia_bootstrap/selfhost.hepta"
    require(digest(compile_image([args.builder, "compile"], ordinary(args.archive / selfhost))) ==
            inventory["COMPILER"] and
            digest(compile_image([args.current_compiler], ordinary(args.current / selfhost))) ==
            inventory["CURRENT_FLAT"], "compiler source reproduction changed")

    # Build the wider compiler in its own namespace. It is never installed
    # over the initial compiler. Record which source required each executable.
    wide_path = args.current_compiler
    wide_passes = {}
    for stage in ("shim1", "wide1", "wide2", "wide3"):
        family = stage[:-1]
        source = args.current / "experiments/hia_wide_direct" / (family + ".hepta")
        expected = {"shim": "25a653359c875911ae311ac1d58ea08ba1acf3ffda9e1b0663b0d0aef17e44d6",
                    "wide": "9febe86a9f15b947bffd0a7a0a758b2e9c748c0fe2a20f20a48b48cca33f5b18"}
        raw = compile_image([wide_path], ordinary(source))
        require(digest(raw) == expected[family], "development compiler differs")
        wide_path = inventory["put"](out / stage, raw)
        wide_passes[stage] = digest(raw)
    require(digest(compile_image([wide_path], ordinary(args.current / selfhost))) == inventory["CURRENT_FLAT"],
            "wide compiler produced a different selfhost image")

    def attempt(job):
        family, role, path = job
        row = dict(rows[path], family=family, role=role)
        archived = ordinary(args.archive / path)
        require(digest(archived) == row["archive"], "archived source changed")
        previous = compile_image([args.builder, "compile"], archived)
        row.update(old_image_sha256=digest(previous), old_bytes=len(previous))
        source = archived
        if row["status"] != "missing":
            source = ordinary(args.current / path)
            require(digest(source) == row["current"], "current source changed")
        row["input_source"] = "archive" if row["status"] == "missing" else "current"
        row["compiler"] = "ordinary"
        now = compile_image([args.current_compiler], source, measure=True)
        if type(now) is dict:
            row.update(ordinary_refusal=now, compiler="wide3")
            now = compile_image([wide_path], source, measure=True)
            if type(now) is dict:
                row.update(wide_refusal=now)
                return row
        row.update(rebuilt_sha256=digest(now), rebuilt_bytes=len(now), same_image=now == previous)
        return row

    jobs = [("helpers", h["name"], h["source"]) for h in model["helpers"]]
    jobs.extend((f["name"], unit["name"], unit["source"]) for f in model["families"] for unit in f["units"])
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(attempt, jobs))
    groups = {}
    for family in sorted({row["family"] for row in results}):
        group = [row for row in results if row["family"] == family]
        groups[family] = dict(total=len(group), paths=count(group),
                              current_images=sum("same_image" in r and r["input_source"] == "current" for r in group),
                              archive_input_images=sum("same_image" in r and r["input_source"] == "archive"
                                                       for r in group),
                              ordinary_refusals=sum("ordinary_refusal" in r for r in group),
                              wide_refusals=sum("wide_refusal" in r for r in group),
                              equal_images=sum(r.get("same_image", False) for r in group))
    recipes = [rows[recipe_path("03", name)] for name in STAGES if name != "configuration"]
    require(inventory["check"](args) == before and current_sources() == files, "inputs changed")
    summary = dict(schema="hepta.audit.worker-role-compatibility.v1", archive=inventory["ARCHIVE"],
                   current=inventory["CURRENT"], catalog=tools, matched_by="same repository-relative path",
                   original_authority=count(rows.values()), install_recipes=count(recipes),
                   wide_passes=wide_passes, groups=groups, elapsed_seconds=time.monotonic() - started, selected=False)
    with (out / "report.json").open("x") as stream:
        json.dump(dict(summary, rows=results, recipes=recipes), stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
