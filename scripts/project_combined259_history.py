# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Restore the fixed public249 generation before unchanged historical readers run.

The complete current input universe and every displaced byte remain recoverable.
This source-only projection does not qualify the combined259 executable or move
historical execution results to a different product generation.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import sys
import types

BASE = "authoring/runtime_combined259_history_v1"
PROFILE = BASE + "/PROFILE.json"
PROFILE_PIN = {'bytes': 93573, 'sha256': '2a1613024f4b3e71afe7aabc24dcefb174aa77a864210009558257e039c701fb'}
SELF = "scripts/project_combined259_history.py"
BINDING = "native/runtime_mcp_sources.json"
SUPPORT = "scripts/public_filebytes_build.py"
JOINED = "tests/hia_native/historical_public58/joined_source_projection.py"
INODE = "tests/hia_native/historical_public58/inode_source_projection.py"
PREIMAGES = "tests/hia_native/historical_public58/combined259_source_preimages"
FALSE_FLAGS = ("native_or_rust_executed", "historical_pass_relabelled",
               "whole_runtime_replaced", "production_activated", "old_path_removed")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(name):
    require(type(name) is str and name and not name.startswith("/")
            and all(p not in ("", ".", "..") for p in name.split("/")),
            "canonical relative source path required")
    return name


def regular(root, name):
    """Read one no-follow regular descriptor and check its complete identity."""
    path = root / canonical(name)
    require(path.resolve(strict=True) == path, "redirected source path: " + name)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "single-link regular source required: " + name)
        raw = stream.read()
        after = os.fstat(stream.fileno())
        now = path.stat(follow_symlinks=False)
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(len(raw) == after.st_size and all(getattr(before, k) == getattr(after, k)
                == getattr(now, k) for k in fields), "source changed during read: " + name)
    return raw, stat.S_IMODE(after.st_mode)


def identity(root, name):
    raw, mode = regular(root, name)
    return {**pin(raw), "mode": mode}


def load(root, name, expected):
    raw, mode = regular(root, name)
    require({**pin(raw), "mode": mode} == expected, "fixed reader changed: " + name)
    module = types.ModuleType("combined259_history_" + Path(name).stem)
    module.__file__ = str(root / name)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def authority(root):
    require(root.is_dir() and root.resolve(strict=True) == root, "physical source root required")
    raw, mode = regular(root, PROFILE)
    require(pin(raw) == PROFILE_PIN and mode == 0o644, "fixed combined259 history profile changed")
    profile = json.loads(raw)
    require(profile["schema"] == "hepta.runtime.combined259-history-source.v1"
            and profile["current_commit"] == "20027cb6eb0ce1069dd3b5e38a65af5450dad7f8"
            and profile["retained_commit"] == "0bf0c48a19ddbf53f5784da008ef475d4c82b4bb",
            "source generation domain changed")
    require(all(profile[k] is False for k in FALSE_FLAGS), "source authority cannot qualify execution")
    binding_raw, binding_mode = regular(root, BINDING)
    require({**pin(binding_raw), "mode": binding_mode} == profile["current_binding"],
            "complete combined259 product binding changed")
    binding = json.loads(binding_raw)
    modes = binding["configured_filebytes_composition"]["source_modes"]
    require(len(binding["sources"]) == 1742 and set(modes) == set(binding["sources"]),
            "complete combined259 construction domain changed")
    for name, expected in binding["sources"].items():
        require(modes[name] in ("100644", "100755"), "unknown source mode")
        require(identity(root, name) == {**expected, "mode": int(modes[name][-3:], 8)},
                "current product source changed: " + name)
    support = load(root, SUPPORT, profile["readers"][SUPPORT])
    domains = support.profiles(root)
    retained = domains["domains"]["current"]
    require(retained["commit"] == profile["retained_commit"] and retained["source_count"] == 1539,
            "fixed original complete domain changed")
    support.inventory(root, retained)
    for name, expected in profile["readers"].items():
        require(identity(root, name) == expected, "original source reader changed: " + name)
    for name, row in profile["workflows"].items():
        require(identity(root, name) == row["current"], "current workflow changed: " + name)
        require(identity(root, row["fixture"]) == row["original"], "original workflow preimage changed")
    native = {p.relative_to(root).as_posix() for p in (root / "native").rglob("*.hepta")}
    require(native == set(profile["current_native_sources"]), "complete current native inventory changed")
    for name, expected in profile["current_native_sources"].items():
        require(identity(root, name) == expected, "current native source changed: " + name)
    require(regular(root, SELF)[0] == Path(__file__).read_bytes(), "executing source projector differs")
    return profile, retained, support


def rows(root, profile, retained):
    result = {}
    for name, item in retained["files"].items():
        target = {"bytes": item["bytes"], "sha256": item["sha256"], "mode": int(item["mode"][-3:], 8)}
        before = identity(root, name)
        if before != target:
            result[name] = {"before": before, "after": target, "fixture": item["physical"]}
    for name, row in profile["workflows"].items():
        require(name not in result, "workflow overlaps product source")
        result[name] = {"before": row["current"], "after": row["original"], "fixture": row["fixture"]}
    for name in profile["relocated_native_sources"]:
        require(name not in result, "native relocation overlaps restored source")
        result[name] = {"before": profile["current_native_sources"][name], "after": None, "fixture": None}
    for name, expected in profile["relocated_inventory_sources"].items():
        require(name not in result and identity(root, name) == expected,
                "current-only original-inventory source changed")
        result[name] = {"before": expected, "after": None, "fixture": None}
    require(set(result) == set(profile["projected_paths"]), "complete source inverse domain changed")
    return result


def snapshot(root, profile):
    inode = load(root, INODE, profile["readers"][INODE])
    names = set(inode.file_names(root)) | set(profile["external_inputs"])
    return {name: identity(root, name) for name in sorted(names)}


def output_paths(source, output):
    require(source.resolve(strict=True) == source and source.is_dir(), "physical source root required")
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and not output.exists() and not output.is_symlink()
            and not output.is_relative_to(source) and not source.is_relative_to(output),
            "fresh independent output required")
    receipt = output.with_name(output.name + ".combined259-source.json")
    require(not receipt.exists() and not receipt.is_symlink(), "source receipt already exists")
    return receipt


def write(root, name, raw, mode):
    path = root / canonical(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        os.fchmod(stream.fileno(), mode)


def project(source, output):
    source, output = Path(source).absolute(), Path(output).absolute()
    receipt_path = output_paths(source, output)
    profile, retained, support = authority(source)
    changes = rows(source, profile, retained)
    before = snapshot(source, profile)
    require(not any(name == PREIMAGES or name.startswith(PREIMAGES + "/") for name in before),
            "reserved physical preimage namespace already populated")
    expected = dict(before)
    for name, row in changes.items():
        require(before[name] == row["before"], "projection preimage changed")
        expected[PREIMAGES + "/" + name] = expected.pop(name)
        if row["after"] is not None:
            expected[name] = row["after"]
    output.mkdir(mode=0o700)
    for name, expected_before in sorted(before.items()):
        raw, mode = regular(source, name)
        require({**pin(raw), "mode": mode} == expected_before, "source changed before projection")
        if name in changes:
            write(output, PREIMAGES + "/" + name, raw, mode)
            row = changes[name]
            if row["after"] is None:
                continue
            raw, mode = regular(source, row["fixture"])
            require({**pin(raw), "mode": mode} == row["after"], "fixed inverse fixture changed")
        write(output, name, raw, mode)
    require(snapshot(source, profile) == before and snapshot(output, profile) == expected,
            "complete projection bytes or modes changed")
    support.verify_view(output, retained)
    original_check = support.original_source_check(output, retained)
    joined = load(output, JOINED, profile["readers"][JOINED])
    joined.admit_joined(output)
    receipt = {"schema": "hepta.runtime.combined259-history-physical-inverse.v1",
               "status": "COMPLETE_SOURCE_PROJECTED", "authority": PROFILE_PIN,
               "source": str(source), "output": str(output), "preimages": PREIMAGES,
               "input_files": before, "projected_files": expected,
               "changed_paths": sorted(changes), "original_source_check": original_check,
               **{key: False for key in FALSE_FLAGS}}
    with receipt_path.open("x") as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write("\n")
    verify(source, output)
    return {"status": receipt["status"], "source_root": str(output),
            "source_files": len(before), "projected_files": len(expected),
            "restored_sources": sum(row["after"] is not None for row in changes.values()),
            "relocated_native_sources": len(profile["relocated_native_sources"]),
            "original_source_check": original_check,
            "receipt": {"path": str(receipt_path), **pin(receipt_path.read_bytes())},
            **{key: False for key in FALSE_FLAGS}}


def verify(source, output):
    source, output = Path(source).absolute(), Path(output).absolute()
    profile, retained, support = authority(source)
    changes = rows(source, profile, retained)
    path = output.with_name(output.name + ".combined259-source.json")
    raw, _ = regular(path.parent, path.name)
    receipt = json.loads(raw)
    require(receipt["schema"] == "hepta.runtime.combined259-history-physical-inverse.v1"
            and receipt["status"] == "COMPLETE_SOURCE_PROJECTED"
            and receipt["authority"] == PROFILE_PIN and receipt["source"] == str(source)
            and receipt["output"] == str(output) and receipt["preimages"] == PREIMAGES
            and receipt["changed_paths"] == sorted(changes), "projection receipt identity changed")
    require(all(receipt[k] is False for k in FALSE_FLAGS), "source receipt falsely claims execution")
    before, actual = snapshot(source, profile), snapshot(output, profile)
    inverse = dict(actual)
    saved_names = {PREIMAGES + "/" + name for name in changes}
    require({name for name in actual if name.startswith(PREIMAGES + "/")} == saved_names,
            "complete physical preimage domain changed")
    for name, row in changes.items():
        saved = PREIMAGES + "/" + name
        require(actual[saved] == row["before"] and regular(output, saved) == regular(source, name),
                "complete physical preimage changed")
        if row["after"] is None:
            require(name not in actual and not (output / name).exists(), "relocated native source returned")
        else:
            require(actual.get(name) == row["after"], "restored historical source changed")
        inverse[name] = inverse.pop(saved)
    require(inverse == before == receipt["input_files"] and actual == receipt["projected_files"],
            "complete source snapshot or inverse changed")
    support.verify_view(output, retained)
    joined = load(output, JOINED, profile["readers"][JOINED])
    joined.admit_joined(output)
    expected_check = {"binding_sha256": retained["binding"]["sha256"], "source_count": 1539,
                      "unchanged_original_source_check_executed": True, "native_executed": False}
    require(receipt["original_source_check"] == expected_check
            and support.original_source_check(output, retained) == expected_check,
            "original source check receipt or current execution changed")
    require(snapshot(source, profile) == before and snapshot(output, profile) == actual
            and regular(path.parent, path.name)[0] == raw, "source or receipt changed during final read")
    return {"status": "COMPLETE_SOURCE_INVERSE_VERIFIED", "source_files": len(before),
            **{key: False for key in FALSE_FLAGS}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    require(sys.flags.isolated and not sys.flags.optimize and sys.dont_write_bytecode,
            "source projection requires -I -B and assertions")
    print(json.dumps((verify if args.verify else project)(args.source, args.output), sort_keys=True))


if __name__ == "__main__":
    main()
