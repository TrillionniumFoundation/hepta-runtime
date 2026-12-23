#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Prepare an explicit private observation view over one original Runtime owner.

The supplied complete catalog is pinned independently of the retained public
view. Preparation joins original build/source receipts and local configured
files; it does not observe a live process, execute a tool, install or activate a
service. The transport reattests the complete upstream catalog before use.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from mcp_tool_contract import ToolContract, canonical, make_contract


SCHEMA = "hepta.process-request-observation.operator-pair.v1"
PROFILE = "private-full-operator-observe-original-v1"
CURRENT_SCHEMA = "hepta.process-request-observation.operator-pair.v2"
CURRENT_PROFILE = "private-full-operator-observe-original-current-v1"
# Versioned definitions captured from the complete original 4a release catalog.
# These are catalog hashes, independently of the selected files' byte hashes.
CURRENT_UPSTREAM = "4e5fe38bfb73f5bcc55c419b88a5b5c733525b917b8a6eebf582e1fed6f460cd"
CURRENT_ROUTE = "8b0f380cb6840aed6c05de94a3bccb09eea3f2c5fc437d9a6c0162c808efadbc"
CURRENT_NATIVE = "f19950972cdec1f8ebea3083031cbf195787cbc44e433fe1fb238748f4b3aaec"
CURRENT_RETAINED = "4419b4aaaa5734b492da792da7b02ea1fa810a1f39284076559afb7790f45ceb"
OBSERVATION = "process_observe_request"
V12 = "f2da99030729db5b2e32b5d47f490363292c0cfa30841ba021b74fe311208fdf"
EXTENSION = "662857e5039a347ca639b7a49732a5759c38852a3b1babf403d3419775bac7bc"
LEGACY_CATALOGS = frozenset((
    "63742708c287e8468d73f27ba85ecc6585afd4adcd76d06b618456730cfaf8ad",
    "61ffd5277dd653cab0f22674b6f3860f7f596291463cf6d761b2b0fef0ac3616",
))
MAX_METADATA = 16 << 20
MAX_PAIR = 2 << 20
MAX_BINARY = 512 << 20
SCOPE = {
    "configured_files_and_catalog_only": True,
    "live_binary_attested": False,
    "live_configuration_attested": False,
    "installed_service_qualified": False,
    "registry_uniqueness_proven": False,
    "automatic_replay_authorized": False,
    "cloud_publication_authorized": False,
}
EVIDENCE_NAMES = frozenset(("catalog_response", "build_receipt", "source_before",
    "source_after", "runtime_binary", "runtime_config", "legacy_contract",
    "retained_contract", "observation_contract"))


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def hex_value(value, width, label):
    require(type(value) is str and re.fullmatch("[0-9a-f]{%d}" % width, value), label)
    return value


def document(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result

    def invalid(value):
        raise ValueError("non-finite JSON number: " + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def identity(row):
    return tuple(getattr(row, name) for name in ("st_dev", "st_ino", "st_mode",
        "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def read_artifact(path, expected_sha256, *, maximum=MAX_METADATA, retain=True):
    """Read one bounded, protected, stable inode; never execute its contents."""
    hex_value(expected_sha256, 64, "explicit artifact SHA256 required")
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "artifact path traverses a symbolic link")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.getuid())
            and not before.st_mode & 0o7022 and 0 <= before.st_size <= maximum,
            "artifact must be bounded, ordinary and protected")
        count, hashed, chunks = 0, hashlib.sha256(), []
        while count <= before.st_size:
            part = os.read(fd, min(1 << 20, before.st_size + 1 - count))
            if not part:
                break
            count += len(part)
            hashed.update(part)
            if retain:
                chunks.append(part)
        require(identity(before) == identity(os.fstat(fd))
            == identity(path.stat(follow_symlinks=False)) and count == before.st_size,
            "artifact changed during capture")
        require(hashed.hexdigest() == expected_sha256, "artifact digest mismatch")
        return (b"".join(chunks) if retain else None), {
            "sha256": hashed.hexdigest(), "bytes": count,
            "mode": format(stat.S_IMODE(before.st_mode), "04o")}
    finally:
        os.close(fd)


def loopback(value):
    require(type(value) is str, "original loopback endpoint required")
    parsed = urlsplit(value)
    require(parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
        and parsed.path == "/mcp" and parsed.port is not None and parsed.port > 0
        and not parsed.username and not parsed.password and not parsed.query
        and not parsed.fragment and value == "http://127.0.0.1:%d/mcp" % parsed.port,
        "one exact original loopback HTTP endpoint required")
    return value


def state_path(value):
    require(type(value) is str and value.startswith("/") and value != "/" and "\\" not in value
        and str(Path(value)) == value and not any(ord(c) < 32 for c in value)
        and all(part not in ("", ".", "..") for part in value.split("/")[1:]),
        "canonical absolute original state path required")
    return value


def selected_subset(selected, full):
    selected.verify_integrity()
    full.verify_integrity()
    require(all(canonical(full.by_name.get(name)) == canonical(tool)
        for name, tool in selected.by_name.items()),
        "selected tool differs from the complete pinned upstream catalog")


def profile_pins(profile):
    if profile == PROFILE:
        return SCHEMA, LEGACY_CATALOGS, V12, None
    if profile == CURRENT_PROFILE:
        return CURRENT_SCHEMA, frozenset((CURRENT_NATIVE,)), CURRENT_RETAINED, CURRENT_UPSTREAM
    raise ValueError("unsupported observation pair profile")


def project_current_contracts(upstream, original_route, original_native, retained):
    """Deterministically project one reviewed catalog without extending owners.

    All 115 upstream definitions are pinned. The 50 and 69 name/annotation sets
    come from the original reviewed contracts; the other 41 full-operator
    definitions are retained verbatim. This function performs no observation.
    """
    for value in (upstream, original_route, original_native, retained):
        value.verify_integrity()
    require(upstream.catalog_sha256 == CURRENT_UPSTREAM
        and original_route.catalog_sha256 ==
            "63742708c287e8468d73f27ba85ecc6585afd4adcd76d06b618456730cfaf8ad"
        and original_native.catalog_sha256 ==
            "61ffd5277dd653cab0f22674b6f3860f7f596291463cf6d761b2b0fef0ac3616"
        and retained.catalog_sha256 == V12, "exact current projection inputs required")
    for old in (original_route, original_native):
        require(all(name in upstream.by_name and canonical(tool["annotations"])
            == canonical(upstream.by_name[name]["annotations"])
            for name, tool in old.by_name.items()), "original owner annotations changed")
    selected_subset(original_route, original_native)
    selected_subset(original_native, retained)
    route = ToolContract(make_contract([copy.deepcopy(upstream.by_name[name])
        for name in original_route.by_name]))
    native = ToolContract(make_contract([copy.deepcopy(upstream.by_name[name])
        for name in original_native.by_name]))
    full = ToolContract(make_contract([copy.deepcopy(upstream.by_name[tool["name"]]
        if tool["name"] in original_native.by_name else tool) for tool in retained.tools]))
    require((route.catalog_sha256, native.catalog_sha256, full.catalog_sha256)
        == (CURRENT_ROUTE, CURRENT_NATIVE, CURRENT_RETAINED),
        "current projection differs from the reviewed version")
    return {"route": route, "native": native, "retained": full}


class PinnedCatalogView(ToolContract):
    """Keep a reviewed request surface while attesting every upstream tool.

    NativeProxy already invokes verify at both catalog attestation sites. This
    explicit view therefore does not change its recovery, retries or sessions.
    """
    def __init__(self, selected, upstream):
        selected_subset(selected, upstream)
        self.upstream_contract = ToolContract(make_contract(copy.deepcopy(upstream.tools)))
        super().__init__(make_contract(copy.deepcopy(selected.tools)))

    def verify_integrity(self):
        super().verify_integrity()
        self.upstream_contract.verify_integrity()
        require(all(canonical(self.upstream_contract.by_name.get(name)) == canonical(tool)
            for name, tool in self.by_name.items()), "selected upstream view drift")

    def verify(self, tools):
        self.verify_integrity()
        self.upstream_contract.verify(tools)


def prepared_contract(retained, observation, *, profile=PROFILE):
    retained.verify_integrity()
    observation.verify_integrity()
    _, _, retained_pin, _ = profile_pins(profile)
    require(retained.catalog_sha256 == retained_pin and observation.catalog_sha256 == EXTENSION
        and set(observation.by_name) == {OBSERVATION}
        and not retained.allows(OBSERVATION), "reviewed retained/observation contract required")
    return ToolContract(make_contract(copy.deepcopy(retained.tools + observation.tools)))


class ObservationPair:
    def __init__(self, value):
        require(type(value) is dict and set(value) == {"schema", "profile", "status",
            "default_selected", "scope", "source", "legacy_owner", "contracts", "evidence"},
            "closed observation pair envelope required")
        schema, legacy_pins, retained_pin, upstream_pin = profile_pins(value["profile"])
        require(value["schema"] == schema
            and value["status"] == "PREPARED" and value["default_selected"] is False
            and canonical(value["scope"]) == canonical(SCOPE), "unsupported observation pair scope")
        source = value["source"]
        require(type(source) is dict and set(source) == {"commit", "tree", "snapshot_sha256"},
            "closed build-source binding required")
        for name in ("commit", "tree"):
            hex_value(source[name], 40, "complete source identity required")
        hex_value(source["snapshot_sha256"], 64, "source snapshot digest required")
        owner = value["legacy_owner"]
        require(type(owner) is dict and set(owner) == {"role", "upstream", "state_dir",
            "runtime_binary", "runtime_config"} and owner["role"] == "original_legacy",
            "only the original legacy owner is eligible")
        loopback(owner["upstream"])
        state_path(owner["state_dir"])
        evidence = value["evidence"]
        require(type(evidence) is dict and set(evidence) == EVIDENCE_NAMES,
            "complete original input bindings required")
        for name, row in evidence.items():
            require(type(row) is dict and set(row) == {"sha256", "bytes", "mode"}
                and type(row["bytes"]) is int and 0 < row["bytes"] <= (
                    MAX_BINARY if name == "runtime_binary" else MAX_METADATA)
                and type(row["mode"]) is str and re.fullmatch("[0-7]{4}", row["mode"])
                and not int(row["mode"], 8) & 0o7022, "invalid bounded input binding")
            hex_value(row["sha256"], 64, "input digest required")
        for name in ("runtime_binary", "runtime_config"):
            require(canonical(owner[name]) == canonical(evidence[name]),
                "original owner input binding mismatch")
        require(bool(int(owner["runtime_binary"]["mode"], 8) & 0o111),
            "original Runtime binary must remain executable")
        contracts = value["contracts"]
        require(type(contracts) is dict and set(contracts) == {"upstream", "legacy", "public"},
            "closed versioned contract projection required")
        self.upstream = ToolContract(contracts["upstream"])
        self.legacy = ToolContract(contracts["legacy"])
        self.public = ToolContract(contracts["public"])
        require(self.legacy.catalog_sha256 in legacy_pins, "unknown retained legacy view")
        require(upstream_pin is None or self.upstream.catalog_sha256 == upstream_pin,
            "current complete upstream catalog differs from the reviewed version")
        require(self.public.allows(OBSERVATION), "observation definition missing")
        self.observation = ToolContract(make_contract([self.public.by_name[OBSERVATION]]))
        retained = ToolContract(make_contract([tool for tool in self.public.tools
            if tool["name"] != OBSERVATION]))
        expected = prepared_contract(retained, self.observation, profile=value["profile"])
        require(expected.catalog_sha256 == self.public.catalog_sha256, "public projection drift")
        selected_subset(self.legacy, self.upstream)
        selected_subset(self.observation, self.upstream)
        selected_subset(self.legacy, retained)
        self.value = copy.deepcopy(value)
        self._wire = canonical(self.value)

    @classmethod
    def load(cls, path, expected_sha256):
        raw, _ = read_artifact(path, expected_sha256, maximum=MAX_PAIR)
        return cls(document(raw))

    def verify_integrity(self):
        require(canonical(self.value) == self._wire, "in-memory observation pair drift")
        for name, contract in (("upstream", self.upstream), ("legacy", self.legacy),
                ("public", self.public)):
            contract.verify_integrity()
            require(canonical(contract.tools) == canonical(
                self.value["contracts"][name]["tools"]), "in-memory contract projection drift")
        self.observation.verify_integrity()
        require(self.observation.catalog_sha256 == EXTENSION, "observation projection drift")

    @property
    def retained_catalog_sha256(self):
        self.verify_integrity()
        return profile_pins(self.value["profile"])[2]

    def admit_local(self, *, upstream, state_dir, runtime_binary, runtime_config):
        self.verify_integrity()
        owner = self.value["legacy_owner"]
        require(loopback(upstream) == owner["upstream"]
            and state_path(str(Path(state_dir).absolute())) == owner["state_dir"],
            "observation must use the original legacy endpoint and state")
        state = Path(owner["state_dir"])
        require(state.resolve(strict=True) == state, "original state traverses a symbolic link")
        fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            require(before.st_uid in (0, os.getuid()) and not before.st_mode & 0o7022,
                "original state directory is not protected")
            _, binary = read_artifact(runtime_binary, owner["runtime_binary"]["sha256"],
                maximum=MAX_BINARY, retain=False)
            raw, config = read_artifact(runtime_config, owner["runtime_config"]["sha256"])
            require(canonical(binary) == canonical(owner["runtime_binary"])
                and canonical(config) == canonical(owner["runtime_config"]),
                "configured original owner files drifted")
            config_value = document(raw)
            require(type(config_value) is dict and config_value.get("state_dir") == str(state),
                "configured Runtime state is not the original legacy state")
            require(identity(before) == identity(os.fstat(fd))
                == identity(state.stat(follow_symlinks=False)), "original state identity changed")
        finally:
            os.close(fd)


def generate_pair(*, inputs, legacy_upstream, legacy_state, expected_commit, expected_tree,
        profile=PROFILE):
    """Join independently pinned original files, without opening any transport."""
    schema, _, _, _ = profile_pins(profile)
    require(type(inputs) is dict and set(inputs) == EVIDENCE_NAMES,
        "all original input paths and digests are mandatory")
    raw, records = {}, {}
    for name in sorted(inputs):
        path, expected = inputs[name]
        raw[name], records[name] = read_artifact(path, expected,
            maximum=MAX_BINARY if name == "runtime_binary" else MAX_METADATA,
            retain=name != "runtime_binary")
    before, after = document(raw["source_before"]), document(raw["source_after"])
    require(type(before) is dict and canonical(before) == canonical(after)
        and before.get("schema") == "hepta.runtime.release-source.v1"
        and before.get("commit") == hex_value(expected_commit, 40, "source commit pin required")
        and before.get("tree") == hex_value(expected_tree, 40, "source tree pin required")
        and type(before.get("files")) is dict and before["files"],
        "original before/after source receipts do not join")
    # This is the existing release receipt's ensure_ascii=True serialization.
    source_hash = digest(json.dumps(before, sort_keys=True, separators=(",", ":"),
        allow_nan=False).encode())
    build = document(raw["build_receipt"])
    require(type(build) is dict and build.get("schema") == "hepta.runtime.private-release-build.v1"
        and build.get("status") == "PASS" and type(build.get("returncode")) is int
        and build["returncode"] == 0
        and build.get("command") == ["cargo", "+1.95.0", "build", "--locked", "--release"]
        and build.get("source_commit") == expected_commit and build.get("source_tree") == expected_tree
        and build.get("source_snapshot_sha256") == source_hash
        and type(build.get("binaries")) is dict
        and canonical(build["binaries"].get("hepta-runtime")) == canonical(records["runtime_binary"]),
        "original release build/source/binary receipts do not join")
    response = document(raw["catalog_response"])
    require(type(response) is dict and set(response) == {"jsonrpc", "id", "result"}
        and response["jsonrpc"] == "2.0" and type(response["id"]) in (str, int)
        and type(response["result"]) is dict
        and set(response["result"]) in ({"tools"}, {"tools", "nextCursor"})
        and response["result"].get("nextCursor") is None,
        "one complete original tools/list response required")
    upstream = ToolContract(make_contract(response["result"]["tools"]))
    legacy = ToolContract(document(raw["legacy_contract"]))
    retained = ToolContract(document(raw["retained_contract"]))
    observation = ToolContract(document(raw["observation_contract"]))
    public = prepared_contract(retained, observation, profile=profile)
    value = {"schema": schema, "profile": profile, "status": "PREPARED",
        "default_selected": False, "scope": copy.deepcopy(SCOPE),
        "source": {"commit": expected_commit, "tree": expected_tree,
            "snapshot_sha256": source_hash},
        "legacy_owner": {"role": "original_legacy", "upstream": loopback(legacy_upstream),
            "state_dir": state_path(str(Path(legacy_state).absolute())),
            "runtime_binary": records["runtime_binary"], "runtime_config": records["runtime_config"]},
        "contracts": {name: make_contract(contract.tools) for name, contract in (
            ("upstream", upstream), ("legacy", legacy), ("public", public))},
        "evidence": records}
    pair = ObservationPair(value)
    pair.admit_local(upstream=legacy_upstream, state_dir=legacy_state,
        runtime_binary=inputs["runtime_binary"][0], runtime_config=inputs["runtime_config"][0])
    return pair


def write_pair(path, pair):
    pair.verify_integrity()
    raw = canonical(pair.value) + b"\n"
    require(len(raw) <= MAX_PAIR, "observation pair exceeds its fixed bound")
    path = Path(path).absolute()
    parent = path.parent
    require(parent.resolve(strict=True) == parent, "output parent traverses a symbolic link")
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(before.st_uid == os.getuid() and not before.st_mode & 0o7022,
            "task-owned protected output parent required")
        out = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            | os.O_CLOEXEC, 0o600, dir_fd=fd)
        with os.fdopen(out, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(fd)
        current = parent.stat(follow_symlinks=False)
        require((before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid)
            == (current.st_dev, current.st_ino, current.st_mode, current.st_uid, current.st_gid),
            "output parent changed")
        readback, _ = read_artifact(path, digest(raw), maximum=MAX_PAIR)
        require(readback == raw, "observation pair readback differs")
    finally:
        os.close(fd)
    return {"path": str(path), "sha256": digest(raw), "bytes": len(raw),
        "status": "PREPARED", "scope": copy.deepcopy(SCOPE)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=(PROFILE, CURRENT_PROFILE), default=PROFILE)
    for name in sorted(EVIDENCE_NAMES):
        parser.add_argument("--" + name.replace("_", "-"), required=True)
        parser.add_argument("--" + name.replace("_", "-") + "-sha256", required=True)
    for name in ("legacy-upstream", "legacy-state", "source-commit", "source-tree", "output"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    pair = generate_pair(inputs={name: (getattr(args, name), getattr(args, name + "_sha256"))
        for name in EVIDENCE_NAMES}, legacy_upstream=args.legacy_upstream,
        legacy_state=args.legacy_state, expected_commit=args.source_commit,
        expected_tree=args.source_tree, profile=args.profile)
    print(json.dumps(write_pair(args.output, pair), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
