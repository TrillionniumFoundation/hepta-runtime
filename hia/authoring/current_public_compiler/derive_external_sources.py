# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive a separately named same-source service manifest and replay its authors.

All 215 retained inputs and every original author gate remain unchanged. Only
the manifest's reviewed Git tuple changes after the 212 upstream files are
matched to that exact clean compiler tree; the three Runtime adapters retain
their original complete author inverses. This grants no native graph verdict.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ORIGINAL = "native/public_hia_service_external_sources.json"
ORIGINAL_PIN = {"bytes": 52671,
    "sha256": "e8b675a44e75db1fa2b4f57a9aa51da25fdb2576702bdbd07ff61df0865a46d5"}
PROFILE = "native/current_hia_compiler_d5e29598.json"
DERIVED = "native/current_hia_service_external_d5e29598.json"
DRIVER = "scripts/public_hia_service_external.py"
UPSTREAM = "authoring/public_hia_service_upstream"


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and path.resolve(strict=True) == path, "source file custody differs: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
             info.st_mode, info.st_nlink) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns,
             after.st_mode, after.st_nlink), "source file changed: " + str(path))
    return raw


def write(path, raw, mode=0o644):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)


def git(source, *arguments):
    return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C", str(source),
        *arguments], env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0"), timeout=30)


def derive(runtime, hepta, output):
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    output = Path(output).absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(runtime) and not output.is_relative_to(hepta),
            "fresh independent author output required")
    original_raw = read(runtime / ORIGINAL)
    require(pin(original_raw) == ORIGINAL_PIN, "complete original external manifest differs")
    original = json.loads(original_raw)
    profile_raw = read(runtime / PROFILE)
    profile = json.loads(profile_raw)
    source_tuple = {"commit": git(hepta, "rev-parse", "HEAD").decode().strip(),
                    "tree": git(hepta, "rev-parse", "HEAD^{tree}").decode().strip()}
    require(source_tuple == {"commit": profile["source_commit"], "tree": profile["source_tree"]}
            and not git(hepta, "status", "--porcelain=v1", "--untracked-files=no"),
            "derived service source is not the selected clean compiler tuple")
    require(original["source_file_count"] == len(original["files"]) == 215
            and len(original["runtime_adapters"]) == 3
            and not original["pending_upstream_correction"], "original service source domain differs")
    captured = {ORIGINAL: original_raw, PROFILE: profile_raw, DRIVER: read(runtime / DRIVER)}
    rows = {}
    for relative, expected in original["files"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts
                and path.as_posix() == relative, "invalid original service source name")
        name = UPSTREAM + "/" + relative
        raw = read(runtime / name)
        require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")}
                and stat.S_IMODE((runtime / name).stat().st_mode) == expected["mode"],
                "retained service source differs: " + relative)
        captured[name] = raw
        if relative in original["runtime_adapters"]:
            rows[relative] = {"runtime_adapter": True, "retained": expected}
            continue
        source_raw = read(hepta / relative)
        entry = git(hepta, "ls-tree", "-z", "HEAD", "--", ":(literal)" + relative)
        metadata, actual_name = entry.rstrip(b"\0").split(b"\t", 1)
        mode, kind, blob = metadata.split()
        require(kind == b"blob" and actual_name.decode() == relative
                and mode in (b"100644", b"100755")
                and int(mode, 8) & 0o777 == expected["mode"]
                and stat.S_IMODE((hepta / relative).stat().st_mode) == expected["mode"]
                and hashlib.sha1(b"blob " + str(len(source_raw)).encode() + b"\0" + source_raw).hexdigest()
                    == blob.decode() and source_raw == raw,
                "retained original source is not byte-exact in the selected compiler: " + relative)
        rows[relative] = {"compiler_source_exact": True, "git_blob": blob.decode(), **expected}
    for relative, expected in original["runtime_files"].items():
        raw = read(runtime / relative)
        require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")}
                and stat.S_IMODE((runtime / relative).stat().st_mode) == expected["mode"],
                "original Runtime adapter source differs: " + relative)
        captured[relative] = raw
    current_raw = original_raw
    changes = []
    for key, new in (("reviewed_source", source_tuple["commit"]),
                     ("reviewed_source_tree", source_tuple["tree"])):
        before = ('"' + key + '": "' + original[key] + '"').encode()
        after = ('"' + key + '": "' + new + '"').encode()
        require(current_raw.count(before) == 1 and after not in current_raw,
                "original manifest tuple anchor differs")
        current_raw = current_raw.replace(before, after)
        changes.append({"before": before.decode(), "after": after.decode(), "count": 1})
    inverse = current_raw
    for row in reversed(changes):
        inverse = inverse.replace(row["after"].encode(), row["before"].encode())
    require(inverse == original_raw, "whole original external manifest inverse differs")
    output.mkdir(mode=0o700)
    view = output / "source-view"
    for name, raw in captured.items():
        write(view / name, raw, stat.S_IMODE((runtime / name).stat().st_mode))
    write(view / DERIVED, current_raw)
    write(output / Path(DERIVED).name, current_raw)
    receipts = {}
    for label, manifest in (("original", ORIGINAL), ("current", DERIVED)):
        target = output / (label + "-authors")
        command = [sys.executable, "-I", "-B", str(view / DRIVER), "--admit-authors", str(view), str(target)]
        if manifest != ORIGINAL:
            command += ["--external-sources", manifest]
        process = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=120, check=False)
        write(output / (label + ".stdout"), process.stdout, 0o600)
        write(output / (label + ".stderr"), process.stderr, 0o600)
        require(process.returncode == 0 and process.stderr == b"",
                "complete original service author replay failed: " + label)
        authors_raw = read(target / "authors.json")
        authors = json.loads(authors_raw)
        expected_manifest = original_raw if label == "original" else current_raw
        require(authors["status"] == "COMPLETE_ORIGINAL_AUTHORS_REPRODUCED"
                and authors["source_manifest"] == pin(expected_manifest)
                and all(authors[key] is True for key in (
                    "sealed_bootstrap_inverse_exact", "inherited_state_inverse_exact",
                    "all_three_original_packers_exact", "all_64_original_component_authors_exact",
                    "source_bytes_executed_directly")), "complete author gate differs: " + label)
        receipts[label] = {"command": command, "returncode": process.returncode,
            "timeout_seconds": 120, "report": {"path": str(target / "authors.json"), **pin(authors_raw)},
            "value": authors}
    expected = dict(receipts["original"]["value"], source_manifest=pin(current_raw))
    require(receipts["current"]["value"] == expected,
            "selected and original service author results differ beyond the source manifest")
    require(all(read(runtime / name) == raw for name, raw in captured.items())
            and all(relative in original["runtime_adapters"]
                    or read(hepta / relative) == captured[UPSTREAM + "/" + relative]
                    for relative in original["files"]), "service source changed during original author replay")
    result = {"schema": "hepta.runtime.current-service-external-source-derivation.v1",
        "status": "COMPLETE_ORIGINAL_AUTHORS_REPRODUCED", "source_identity": source_tuple,
        "original_manifest": {"path": ORIGINAL, **pin(original_raw)},
        "current_manifest": {"path": DERIVED, **pin(current_raw)},
        "compiler_profile": {"path": PROFILE, **pin(profile_raw)},
        "constructor": {"path": DRIVER, **pin(captured[DRIVER])},
        "files": rows, "source_count": 215, "compiler_source_count": 212,
        "runtime_adapter_count": 3, "original_runtime_source_count": len(original["runtime_files"]),
        "manifest_changes": changes, "whole_original_manifest_inverse_exact": True,
        "all_64_original_component_authors_exact": True, "all_three_original_packers_exact": True,
        "both_profiles_original_authors_executed": True,
        "original_author_results_equal_except_manifest": True,
        "authors": {name: {key: value for key, value in row.items() if key != "value"}
                    for name, row in receipts.items()},
        "native_service_built": False, "whole_public_graph_current": False,
        "whole_public_runtime_qualified": False}
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    write(output / "DERIVATION.json", raw)
    return {"status": result["status"], "report": str(output / "DERIVATION.json"), **pin(raw)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.runtime, args.hepta, args.output), sort_keys=True), flush=True)
