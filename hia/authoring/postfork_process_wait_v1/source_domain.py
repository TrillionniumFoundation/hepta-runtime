#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit process-wait postfork sources through complete physical predecessors.

The 2684-source wait predecessor and 2623-source reader predecessor have
separate directories. This source gate grants no cold or native qualification.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import types

HERE = "authoring/postfork_process_wait_v1/"
SELF = HERE + "source_domain.py"
AUTHOR = HERE + "author_successor.py"
RELATION = HERE + "SOURCE_RELATION.json"
PROVIDER = HERE + "current_compiler_provider.py"
ENTRY = HERE + "qualify_postfork_fc5e.py"
MANIFEST = HERE + "retained/INPUTS.json"
MANIFEST_PIN = {"bytes": 1763, "sha256": "f87c6ad16eb60f26ef9c4f9f35697a9a10b42d23a94705ab559f1d7633009dea"}
BINDING = "native/runtime_mcp_sources.json"
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
OWNER = "scripts/hia_native_public_source.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
README = "native/README.md"
MIGRATION = "native/migration.json"
OLD_PROVIDER = "authoring/ssh_master_async/current_compiler_provider.py"
OLD_ENTRY = "authoring/ssh_master_async/qualify_postfork_fc5e.py"
WAIT = "authoring/public_process_wait_v1/integrate_source.py"
RETAINED = (BINDING, MAP, OWNER, PREPARE, README, MIGRATION)
SOURCES = tuple(sorted((SELF, AUTHOR, RELATION, PROVIDER, ENTRY, MANIFEST,
    HERE + "source_domain_controls.py", HERE + "README.md",
    *(HERE + "retained/" + name for name in RETAINED))))
PROFILE = "public-process-wait-postfork-current-v1"
CURRENT_COUNT = 2684 + len(SOURCES)
LOCAL_COMMIT = "6dadc4afb4212d39a1b3018b4ac59e3a204bdd43"
PUBLISHED_COMMIT = "738e6eaac4866637abd89c6b45c1e773cab7fc67"
PREDECESSOR_TREE = "c82b44ad0b9b268fa8553c6a0571d067f2c523aa"
EXACT25_COMMIT = "25f32efe9a51e53d4a1782f7165bddaaab00d635"
FALSE_FLAGS = ("native_qualified", "complete_cold_qualified", "installed_qualified",
               "current_product_qualified", "production_activated",
               "historical_qualification_transferred", "old_pins_changed")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def record(raw, mode=0o644):
    return {**pin(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), "mode": mode}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate source-domain JSON key")
        value[key] = item
    return value


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def source_path(root, name):
    require(type(name) is str and name, "source member name is not a string")
    path = Path(name)
    require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == name,
            "source-domain member escaped its root")
    return Path(root) / name


def physical(path):
    path = Path(path).absolute()
    before = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_size", "st_nlink",
              "st_mtime_ns", "st_ctime_ns")
    stamp = lambda value: {key: getattr(value, key) for key in fields}
    identity = stamp(before)
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1 and before.st_uid == os.geteuid()
            and stat.S_IMODE(before.st_mode) in (0o644, 0o755),
            "canonical owned single-link source required: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(fd)) == identity, "source changed before descriptor read")
        remaining, chunks = before.st_size + 1, []
        while remaining:
            part = os.read(fd, min(remaining, 1 << 20))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == identity
                and stamp(path.lstat()) == identity, "source changed during descriptor read")
        return raw, identity
    finally:
        os.close(fd)


def read(root, name):
    return physical(source_path(root, name))[0]


def module(root, name, raw=None):
    path = source_path(root, name)
    selected = read(root, name) if raw is None else raw
    require(read(root, name) == selected, "executed physical source differs")
    value = types.ModuleType("process_wait_postfork_" + Path(name).stem)
    value.__file__ = str(path)
    exec(compile(selected, str(path), "exec", dont_inherit=True), value.__dict__)
    require(value.__file__ == str(path), "source-domain module changed its origin")
    return value


def retained(root, capture=None):
    take = (lambda name: read(root, name)) if capture is None else capture
    raw = take(MANIFEST)
    require(pin(raw) == MANIFEST_PIN, "complete process-wait predecessor manifest differs")
    value = decode(raw)
    require(value == {"schema": "hepta.runtime.postfork-process-wait-inputs.v1",
        "local_source_commit": LOCAL_COMMIT, "published_commit": PUBLISHED_COMMIT,
        "source_tree": PREDECESSOR_TREE, "source_root": "hia",
        "files": value["files"], "native_qualification_transferred": False}
        and set(value["files"]) == set(RETAINED), "predecessor publication identity differs")
    result = {}
    for name, expected in value["files"].items():
        body = take(HERE + "retained/" + name)
        require(record(body) == expected, "complete retained predecessor differs: " + name)
        result[name] = body
    require(len(decode(result[BINDING])["sources"]) == 2684,
            "complete wait predecessor source domain differs")
    return result


def git(root, *args):
    return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C", str(root), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0",
                 GIT_TERMINAL_PROMPT="0"), timeout=30)


def git_members(root, expected):
    require(set(expected) == {"commit", "tree"}
            and {"commit": git(root, "rev-parse", "HEAD").decode().strip(),
                 "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()} == expected
            and not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
            "current postfork source requires its exact clean Runtime tuple")
    result = {}
    for row in git(root, "ls-tree", "-rz", expected["commit"]).split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t")
        mode, kind, blob = meta.split()
        require(kind == b"blob" and mode in (b"100644", b"100755"),
                "postfork source tree contains a nonordinary Git member")
        decoded = name.decode("utf-8")
        require(decoded not in result, "duplicate Git source member")
        result[decoded] = {"mode": int(mode, 8) & 0o777, "git_blob": blob.decode()}
    return result


def inventory(root):
    names = set()
    for parent, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            path = Path(parent) / name
            require(path.resolve(strict=True) == path and path.is_dir(),
                    "source view has a noncanonical directory")
        for name in files:
            path = Path(parent) / name
            require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode),
                    "source view has a nonordinary member")
            names.add(path.relative_to(root).as_posix())
    return names


def put(root, name, raw, mode=0o644):
    path = source_path(root, name)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(path.parent.resolve(strict=True) == path.parent, "source view parent changed")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(raw)
        os.fchmod(descriptor, mode)
    finally:
        os.close(descriptor)
    observed, identity = physical(path)
    require(observed == raw, "materialized source view bytes differ")
    return {"identity": identity, **record(raw, mode)}


class SourceDomain:
    def __init__(self, root, area, binding_raw, *, capture=None, expected_runtime=None,
                 check_budget=None, fixture_only=False):
        self.root, self.area = Path(root).absolute(), Path(area).absolute()
        require(self.root.resolve(strict=True) == self.root and not self.area.exists()
                and self.area.parent.resolve(strict=True) == self.area.parent
                and not self.area.is_relative_to(self.root), "fresh independent source view required")
        self.capture_callback, self.budget = capture, check_budget or (lambda: None)
        self.current_rows, self.views, self.current = {}, {}, {}
        self.expected_runtime = expected_runtime
        require((expected_runtime is None) == (fixture_only is True),
                "source fixtures and exact Git admission must be explicitly distinct")
        self.members = git_members(self.root, expected_runtime) if expected_runtime else None
        self.current_binding = binding_raw
        require(self.take(BINDING) == binding_raw, "source binding changed before admission")
        binding = decode(binding_raw)
        old = retained(self.root, self.take)
        predecessor = decode(old[BINDING])
        require(binding.get("schema") == predecessor["schema"]
                and type(binding.get("sources")) is dict
                and set(binding["sources"]) == set(predecessor["sources"]) | set(SOURCES)
                and len(binding["sources"]) == CURRENT_COUNT,
                "complete current postfork source domain differs")
        for name, expected in sorted(binding["sources"].items()):
            self.budget()
            body = self.take(name)
            require(pin(body) == expected, "current source is not physically bound: " + name)
        for name in (PREPARE, README, MIGRATION, "native/migration_target.json"):
            self.take(name)
        require(inventory(self.root / HERE) == {
                    name.removeprefix(HERE) for name in SOURCES},
                "postfork attachment directory contains an undeclared source")
        author = module(self.root, AUTHOR, self.current[AUTHOR])
        self.capsule_relation = author.expected_relation(self.root)
        require(self.current[RELATION] == encode(self.capsule_relation),
                "complete physical provider derivation differs")
        expected_map = decode(old[MAP])
        for name in SOURCES:
            require(name not in expected_map["additions"], "attachment replaced a predecessor input")
            expected_map["additions"][name] = record(self.current[name])
        require(self.current[MAP] == encode(expected_map), "complete current source map differs")
        expected_owner, _ = author.replace(old[OWNER], [(
            "MAP_PIN = " + repr(pin(old[MAP])) + "\n",
            "MAP_PIN = " + repr(pin(self.current[MAP])) + "\n")])
        require(self.current[OWNER] == expected_owner, "current source owner changed outside its map pin")
        inverse = decode(binding_raw)
        for name in SOURCES:
            del inverse["sources"][name]
        inverse["sources"][MAP], inverse["sources"][OWNER] = pin(old[MAP]), pin(old[OWNER])
        require(inverse["public_hia_service_extension"]["source_relation"] == pin(self.current[MAP]),
                "current public metadata does not bind its complete map")
        inverse["public_hia_service_extension"]["source_relation"] = pin(old[MAP])
        require(encode(inverse) == old[BINDING], "complete 2684 binding or metadata inverse differs")
        require(self.current[MIGRATION] == old[MIGRATION], "source admission changed migration qualification")
        expected_prepare = author.preparation(old, binding_raw, self.current[MAP], self.current[OWNER])
        require(self.current[PREPARE] == expected_prepare,
                "preparation changed a retained profile or function body")
        expected_readme, _ = author.replace(old[README], [(
            "The complete current source binding contains 2684 inputs.",
            "The complete current source binding contains " + str(CURRENT_COUNT) + " inputs.")])
        require(self.current[README] == expected_readme, "current registration source count differs")
        owner = module(self.root, OWNER, self.current[OWNER])
        require(owner.verify_current(self.root)["current_binding"] == pin(binding_raw),
                "current complete public source replay differs")
        self.area.mkdir(mode=0o700)
        extras = {BINDING, PREPARE, README, MIGRATION, "native/migration_target.json"}
        self.wait_root = self.area / "wait-2684"
        self.exact25_root = self.area / "reader-2623"
        self.materialize(self.wait_root, predecessor, old, extras)
        wait = module(self.wait_root, WAIT)
        self.wait_admission = wait.generate(self.wait_root)
        require(self.wait_admission["source_count"] == 2684
                and self.wait_admission["whole_exact25_binding_inverse_exact"] is True,
                "original complete wait source admission differs")
        exact = wait.retained(self.wait_root)
        self.exact25_binding = exact[BINDING]
        exact_binding = decode(self.exact25_binding)
        require(len(exact_binding["sources"]) == 2623,
                "complete unchanged postfork reader domain differs")
        self.materialize(self.exact25_root, exact_binding, exact, extras)
        api = module(self.exact25_root, OLD_PROVIDER)
        require(api._EXECUTED_PATH == self.exact25_root / OLD_PROVIDER
                and api._EXECUTED_SOURCE == self.current[OLD_PROVIDER],
                "retained provider did not execute its physical source")
        followup, _, _ = api.reader_followup_binding_predecessor(self.exact25_binding)
        rebuilt = api.rebuilt_binding_predecessor(self.exact25_binding)
        capture_prior = api.capture_binding_predecessor(self.exact25_binding)
        self.original_binding = api.binding_predecessor(self.exact25_binding)
        self.inverse_chain = [
            {"name": "wait-source", "source_count": 2684, **pin(old[BINDING])},
            {"name": "exact25-reader", "source_count": 2623, **pin(self.exact25_binding)},
            {"name": "retained-413-reader", "source_count": len(decode(followup)["sources"]), **pin(followup)},
            {"name": "rebuilt-campaign", "source_count": len(decode(rebuilt)["sources"]), **pin(rebuilt)},
            {"name": "source-capture", "source_count": len(decode(capture_prior)["sources"]), **pin(capture_prior)},
            {"name": "original-provider", "source_count": len(decode(self.original_binding)["sources"]),
             **pin(self.original_binding)},
        ]
        self.recheck()
        self.receipt_path = self.area / "SOURCE_READBACK.json"
        put(self.area, self.receipt_path.name, encode(self.report()))

    def take(self, name):
        path = source_path(self.root, name)
        raw, identity = physical(path)
        if self.capture_callback:
            require(self.capture_callback(path) == raw, "provider and admission physical captures differ")
        if name in self.current_rows:
            require(self.current_rows[name]["identity"] == identity and self.current[name] == raw,
                    "source-domain physical custody changed")
        actual = record(raw, stat.S_IMODE(identity["st_mode"]))
        if self.members is not None:
            require(self.members.get(name) == {key: actual[key] for key in ("mode", "git_blob")},
                    "current physical source differs from its exact Git blob: " + name)
        self.current_rows[name] = {"identity": identity, **actual}
        self.current[name] = raw
        return raw

    def materialize(self, view, binding, replaced, extras):
        view.mkdir(mode=0o700)
        rows = {}
        for name in sorted(set(binding["sources"]) | extras):
            self.budget()
            raw = replaced[name] if name in replaced else self.current[name]
            if name in binding["sources"]:
                require(pin(raw) == binding["sources"][name],
                        "complete predecessor physical source differs: " + name)
            mode = 0o644 if name in replaced else self.current_rows[name]["mode"]
            rows[name] = put(view, name, raw, mode)
        require(inventory(view) == set(rows), "materialized predecessor source inventory differs")
        self.views[view] = rows

    def recheck(self):
        self.budget()
        if self.expected_runtime is not None:
            require(git_members(self.root, self.expected_runtime) == self.members,
                    "current source Git tree changed after physical admission")
        for name, row in self.current_rows.items():
            self.budget()
            raw, identity = physical(source_path(self.root, name))
            require(identity == row["identity"] and record(raw, row["mode"]) == {
                key: value for key, value in row.items() if key != "identity"},
                "current physical source changed after admission: " + name)
        for view, rows in self.views.items():
            require(inventory(view) == set(rows), "complete physical predecessor view changed")
            for name, row in rows.items():
                self.budget()
                raw, identity = physical(source_path(view, name))
                require(identity == row["identity"] and record(raw, row["mode"]) == {
                    key: value for key, value in row.items() if key != "identity"},
                    "physical predecessor source changed after admission: " + name)
        self.budget()

    def report(self):
        return {"schema": "hepta.runtime.postfork-process-wait-source-admission.v1",
            "status": "SOURCE_ADMISSION_PASS" if self.members is not None else "SOURCE_FIXTURE_PASS",
            "runtime": self.expected_runtime,
            "current_binding": pin(self.current_binding), "current_source_count": CURRENT_COUNT,
            "complete_current_physical_sources": len(self.current_rows),
            "current_git_members_verified": self.members is not None,
            "source_relation": pin(encode(self.capsule_relation)),
            "fixed_wait_predecessor": {"local_commit": LOCAL_COMMIT,
                "published_commit": PUBLISHED_COMMIT, "tree": PREDECESSOR_TREE},
            "exact25_predecessor_commit": EXACT25_COMMIT,
            "inverse_chain": self.inverse_chain,
            "physical_views": {str(view): {"files": len(rows),
                "inventory": pin(encode({name: {key: value for key, value in row.items()
                    if key != "identity"} for name, row in rows.items()}))}
                for view, rows in self.views.items()},
            "retained_reader_path": str(self.exact25_root / OLD_PROVIDER),
            "original_aggregate_seconds": 300, "original_cold_wall_seconds": 180,
            **dict.fromkeys(FALSE_FLAGS, False)}


def admit_provider(provider, binding_raw):
    return SourceDomain(provider.root, provider.area.with_name(provider.area.name + "-source"),
        binding_raw, capture=provider.capture, expected_runtime=provider.expected_runtime,
        check_budget=provider.check_budget)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runtime-commit", required=True)
    parser.add_argument("--runtime-tree", required=True)
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    require(Path(__file__).absolute() == root / SELF, "admission must execute its selected physical source")
    admission = SourceDomain(root, args.output.absolute(), read(root, BINDING),
        expected_runtime={"commit": args.runtime_commit, "tree": args.runtime_tree})
    print(json.dumps(admission.report(), sort_keys=True, indent=2))


if __name__ == "__main__":
    os.umask(0o022)
    main()
