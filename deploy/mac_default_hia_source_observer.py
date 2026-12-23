#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe installed default-Worker source through one ordinary durable owner.

This separately versioned Runtime entry uses the unchanged Hepta source loader.
It writes only a fresh private evidence directory, never an installed source,
Worker state, configuration, service, or positive installation admission.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

SCHEMA = "hepta.mac.default12-source-binding.v1"
REPORT = "hepta.mac.default12-source-custody.v1"
OBSERVER_SHA256 = "72b99f85b23b6bb08b432f5ad7d37a4a4bc01412166b8328c5bbfd92536c587d"
PREFLIGHT_SHA256 = "9e505ef39697fb3f27e05e01e6f363a567c3f0bf90c363e3aaee771741ce709e"
PHYSICAL_SHA256 = "880796bbe566b94201af9347614ce3370ee39d599bdf1ddf70944880276e5414"
BASE = {"host", "working_directory", "python_executable", "state_root", "artifact_roots",
        "timeout_seconds", "memory_max_bytes", "worker_sha256", "backend_sha256", "catalog_sha256"}
SELECTION = {"native_helpers_manifest", "native_helpers_sha256"}
PIN_KEYS = {"worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"}
SELECTORS = {"HEPTA_HIA_AGENT_IDENTITY_MANIFEST": "hepta.hia.agent-identity-native.v1",
             "HEPTA_HIA_AGENT_JOURNAL_MANIFEST": "hepta.hia.agent-journal-native.v2",
             "HEPTA_HIA_SLOT_LEDGER_MANIFEST": "hepta.hia.slot-ledger-native.v1"}

def require(value, message):
    if not value:
        raise ValueError(message)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def absolute(value):
    require(type(value) is str and value.startswith("/") and len(value.encode()) <= 4096
            and not any(ord(c) < 32 for c in value)
            and all(part not in ("", ".", "..") for part in value.split("/")[1:]),
            "canonical source path required")
    return Path(value)

def bootstrap(path, expected):
    path = absolute(str(path))
    require(path.resolve(strict=True) == path, "source helper path is aliased")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        first = os.fstat(stream.fileno())
        require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1
                and first.st_uid == os.geteuid() and not first.st_mode & 0o6022
                and first.st_size <= 1024 * 1024, "trusted original source helper required")
        raw = stream.read(1024 * 1024 + 1)
        last = os.fstat(stream.fileno())
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns",
                  "st_mode", "st_uid", "st_nlink")
        require(len(raw) == first.st_size and all(getattr(first, k) == getattr(last, k)
                == getattr(os.stat(path, follow_symlinks=False), k) for k in fields),
                "source helper changed while captured")
    require(sha(raw) == expected, "original source helper pin differs")
    module = types.ModuleType(path.stem)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module

def validate(value):
    fields = {"schema", "phase", "observation_id", "host", "python_executable",
              "hepta_root", "runtime_root", "source_pair", "source_trees",
              "candidate_path", "candidate_sha256", "configuration_path",
              "configuration_sha256", "worker_profile_sha256", "output_directory"}
    require(type(value) is dict and set(value) == fields and value["schema"] == SCHEMA
            and value["phase"] in {"before", "after"}
            and type(value["observation_id"]) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value["observation_id"]),
            "explicit default source observation binding required")
    require(type(value["host"]) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value["host"]),
            "fixed configured host identity required")
    pair, trees = value["source_pair"], value["source_trees"]
    require(type(pair) is dict and set(pair) == {"hepta_commit", "runtime_commit", "installation"}
            and all(type(pair[k]) is str and re.fullmatch(r"[0-9a-f]{40}", pair[k])
                    for k in ("hepta_commit", "runtime_commit"))
            and type(pair["installation"]) is dict and set(pair["installation"]) == PIN_KEYS
            and all(type(x) is str and re.fullmatch(r"[0-9a-f]{64}", x) for x in pair["installation"].values()),
            "exact source pair and all four installation pins required")
    require(type(trees) is dict and set(trees) == {"hepta", "runtime"}
            and all(type(x) is str and re.fullmatch(r"[0-9a-f]{40}", x) for x in trees.values()),
            "complete original source trees required")
    for key in ("candidate_sha256", "configuration_sha256", "worker_profile_sha256"):
        require(type(value[key]) is str and re.fullmatch(r"[0-9a-f]{64}", value[key]),
                "complete candidate/configuration binding required")
    for key in ("hepta_root", "runtime_root", "python_executable", "candidate_path",
                "configuration_path", "output_directory"):
        absolute(value[key])
    output = value["output_directory"]
    require(all(output != value[k] and not output.startswith(value[k] + "/")
                for k in ("hepta_root", "runtime_root")), "evidence output overlaps source")
    return value

def capture_source(observer, physical, root, commit, tree):
    """Reuse the original complete Git reader; retain every physical identity."""
    rows = {}
    directory_before = os.stat(root, follow_symlinks=False)
    require(stat.S_ISDIR(directory_before.st_mode) and directory_before.st_uid == os.geteuid()
            and not directory_before.st_mode & 0o022, "trusted source root required")
    original = observer.snapshot
    def capture(path, label="source input", max_bytes=observer.MAX_FILE_BYTES):
        raw, metadata = physical.snapshot(path, max_bytes)
        key = str(Path(path).relative_to(root))
        require(key not in rows, "source snapshot repeats a physical input")
        rows[key] = metadata
        return raw, {"path": metadata["path"], "bytes": metadata["bytes"],
                     "sha256": metadata["sha256"], "source_mode": format(metadata["mode"], "04o")}
    observer.snapshot = capture
    try:
        source = observer.source_snapshot(root, commit, tree)
    finally:
        observer.snapshot = original
    require(set(rows) == set(source["files"]), "complete source physical map differs")
    directory_after = os.stat(root, follow_symlinks=False)
    require(physical.metadata(directory_before) == physical.metadata(directory_after),
            "complete source root physical identity changed")
    return source, {"root": physical.metadata(directory_after), "files": rows}

def capture_inputs(physical, binding, configuration):
    paths = {
        "candidate": (binding["candidate_path"], 16 * 1024 * 1024),
        "configuration": (binding["configuration_path"], 16 * 1024 * 1024),
        "python": (binding["python_executable"], 512 * 1024 * 1024),
        "native_helpers": (configuration["hia_worker"]["native_helpers_manifest"], 65536)}
    captured = {}
    for name, (path, cap) in paths.items():
        raw, metadata = physical.snapshot(path, cap, executable=name == "python")
        captured[name] = metadata
        if name == "native_helpers":
            bundle = physical.decode(raw)
    require(captured["candidate"]["sha256"] == binding["candidate_sha256"]
            and captured["configuration"]["sha256"] == binding["configuration_sha256"]
            and captured["native_helpers"]["sha256"] == binding["source_pair"]["installation"]["native_helpers_sha256"],
            "actual original source inputs differ")
    require(type(bundle) is dict and set(bundle) == {"schema", "abi", "target", "helpers"}
            and bundle["schema"] == "hepta.hia.native-helpers.v1"
            and bundle["abi"] == "hia-byte-six-argument-v1"
            and bundle["target"] == "linux-x86_64-lp64"
            and type(bundle["helpers"]) is list and len(bundle["helpers"]) == 3
            and {row.get("selector") for row in bundle["helpers"]} == set(SELECTORS),
            "complete original native helper bundle required")
    for row in bundle["helpers"]:
        require(type(row) is dict and set(row) == {"selector", "manifest_path", "manifest_sha256"},
                "native helper selector differs")
        selector = row["selector"]
        raw, metadata = physical.snapshot(absolute(row["manifest_path"]), 65536)
        require(metadata["sha256"] == row["manifest_sha256"], "native helper manifest differs")
        manifest = physical.decode(raw)
        require(type(manifest) is dict and set(manifest) == {
            "schema", "source_sha256", "compiler_sha256", "image_path", "image_sha256"}
            and manifest["schema"] == SELECTORS[selector]
            and type(manifest["image_path"]) is str
            and Path(manifest["image_path"]).name == manifest["image_path"]
            and manifest["image_path"] not in {"", ".", ".."}, "ordinary selected helper manifest required")
        image = absolute(row["manifest_path"]).parent / manifest["image_path"]
        _, image_metadata = physical.snapshot(image, 8 * 1024 * 1024)
        require(image_metadata["sha256"] == manifest["image_sha256"], "native helper image differs")
        captured[selector + ":manifest"], captured[selector + ":image"] = metadata, image_metadata
    return captured

def observe(binding):
    binding = validate(binding)
    require(sys.flags.isolated and sys.dont_write_bytecode and os.uname().sysname == "Linux"
            and os.getcwd() == binding["hepta_root"] and sys.executable == binding["python_executable"],
            "original isolated installed interpreter, Linux host and cwd required")
    hepta, runtime = absolute(binding["hepta_root"]), absolute(binding["runtime_root"])
    require(Path(__file__).absolute() == runtime / "deploy/mac_default_hia_source_observer.py",
            "source observation must execute the selected Runtime entry")
    physical = bootstrap(runtime / "deploy/mac_private_config_observer.py", PHYSICAL_SHA256)
    observer = bootstrap(hepta / "tools/hia_worker_source_observer.py", OBSERVER_SHA256)
    support = bootstrap(hepta / "tools/hia_candidate_preflight.py", PREFLIGHT_SHA256)
    sources, identities = {}, {}
    for name, root in (("hepta", hepta), ("runtime", runtime)):
        sources[name], identities[name] = capture_source(
            observer, physical, root, binding["source_pair"][name + "_commit"], binding["source_trees"][name])
    support.configure_runtime(runtime, binding["source_pair"]["runtime_commit"])
    candidate, _, _ = support.load_candidate(
        absolute(binding["candidate_path"]), binding["candidate_sha256"], absolute(binding["configuration_path"]))
    configuration = physical.decode(physical.snapshot(binding["configuration_path"], 16 * 1024 * 1024)[0])
    profile = configuration["hia_worker"]
    require(candidate["schema"] == support.SELECTED_SCHEMA
            and candidate["source_pair"] == binding["source_pair"]
            and candidate["configuration_sha256"] == binding["configuration_sha256"]
            and candidate["worker_profile_sha256"] == binding["worker_profile_sha256"]
            and type(profile) is dict and set(profile) == BASE | SELECTION
            and profile["working_directory"] == binding["hepta_root"]
            and profile["python_executable"] == binding["python_executable"]
            and profile["host"] == binding["host"]
            and type(profile["timeout_seconds"]) is int and profile["timeout_seconds"] == 120
            and type(profile["memory_max_bytes"]) is int and profile["memory_max_bytes"] == 1024**3,
            "actual default candidate/profile differs")
    inputs = capture_inputs(physical, binding, configuration)
    # The unchanged source loader must run again after the complete input
    # observations. It rechecks full worker bytes, original Git and all pins.
    final_candidate, _, _ = support.load_candidate(
        absolute(binding["candidate_path"]), binding["candidate_sha256"], absolute(binding["configuration_path"]))
    require(canonical(final_candidate) == canonical(candidate), "candidate changed during source observation")
    require(capture_inputs(physical, binding, configuration) == inputs,
            "selected source input or physical identity changed during observation")
    for name, root in (("hepta", hepta), ("runtime", runtime)):
        last, physical_after = capture_source(
            observer, physical, root, binding["source_pair"][name + "_commit"], binding["source_trees"][name])
        require(last == sources[name] and physical_after == identities[name],
                "full source bytes, directory identity or physical file identity changed")
    custody = {"schema": REPORT, "status": "observed", "binding": binding, "sources": sources,
               "physical": identities, "inputs": inputs,
               "complete_source_after_sha256": sha(canonical({"sources": sources, "physical": identities})),
               "original_load_candidate_before_and_after": True, "production_deployed": False,
               "execution_qualified": False}
    raw = canonical(custody) + b"\n"
    require(len(raw) <= 32 * 1024 * 1024, "complete custody map exceeds publication bound")
    support.publish(absolute(binding["output_directory"]), {"source-custody.json": raw})
    return {"schema": REPORT, "status": "observed", "phase": binding["phase"],
            "source_pair_sha256": sha(canonical(binding["source_pair"])),
            "candidate_sha256": binding["candidate_sha256"],
            "configuration_sha256": binding["configuration_sha256"],
            "custody_sha256": sha(raw), "custody_bytes": len(raw),
            "production_deployed": False, "execution_qualified": False}

def main():
    try:
        require(len(sys.argv) == 2 and len(sys.argv[1].encode()) <= 65536, "one bounded source binding required")
        # Duplicate/nonfinite JSON members are refused by the unchanged decoder.
        preliminary = json.loads(sys.argv[1])
        runtime = absolute(preliminary["runtime_root"])
        physical = bootstrap(runtime / "deploy/mac_private_config_observer.py", PHYSICAL_SHA256)
        result = observe(physical.decode(sys.argv[1].encode()))
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        print(json.dumps({"status": "rejected", "error_type": type(error).__name__,
                          "error": str(error)[:1024], "production_deployed": False}), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
