#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the closed four-outcome source projection from complete original files.

This authoring step does not run a Worker, grant authority, or qualify a policy.
The source and image arguments must be the retained actual native build products.
The Rust consumer also checks every complete original and projected byte string.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import stat

PROFILE = "same-boot-legacy-worker-system-manager-installed-gateway-terminal-development-v1"
SCOPE = "system-manager-installed-gateway-legacy-terminal-v1"
INSTALLATION = "same-boot-system-manager-installed-gateway-development-v1"
COMPILER = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
START_ORIGINAL = "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2"
START_SELECTED = "3873f73de457fef78ad467a429952455fde16f229cd950105a23320499042173"
SCHEMA = "hepta.hia.legacy-installed-terminal-source-projection.v1"
RUNTIME = Path("src/mcp/runtime")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def raw_file(path, maximum=1 << 20):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        and 0 < before.st_size <= maximum, "complete private file required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
        "st_size", "st_mtime_ns", "st_ctime_ns")
    require(len(raw) == before.st_size and all(getattr(before, key) == getattr(after, key)
        for key in fields), "source changed while reading: " + str(path))
    return raw


def source_file(root, relative):
    return raw_file(Path(root) / relative).decode("utf-8")


def start_code(jobs):
    match = re.search(r'const START_CODE: &str = r#"(.*?)"#;', jobs, re.S)
    require(match is not None, "complete original Legacy START literal absent")
    source = match.group(1)
    require(digest(source.encode()) == START_ORIGINAL, "original Legacy START differs")
    ast.parse(source)
    return source


class Projection:
    def __init__(self, original):
        self.original = original
        self.selected = original
        self.patches = []

    def patch(self, before, after, count=1):
        require(type(count) is int and 1 <= count <= 4 and before and after,
            "closed projection boundary required")
        require(self.selected.count(before) == count and after not in self.selected,
            "projection anchor differs: " + before[:160])
        self.selected = self.selected.replace(before, after)
        self.patches.append({"before": before, "after": after, "count": count})

    def finish(self):
        require(0 < len(self.patches) <= 32, "closed projection count exceeded")
        ast.parse(self.selected)
        restored = self.selected
        for patch in reversed(self.patches):
            require(restored.count(patch["after"]) == patch["count"], "inverse anchor differs")
            restored = restored.replace(patch["after"], patch["before"])
        require(restored == self.original, "complete original inverse differs")
        original = self.original.encode()
        selected = self.selected.encode()
        require(0 < len(original) <= 1 << 20 and 0 < len(selected) <= 1 << 20,
            "projection source bound exceeded")
        return {"source_bytes": len(original), "source_sha256": digest(original),
            "output_bytes": len(selected), "output_sha256": digest(selected),
            "patches": self.patches}


def generate(basis, policy_source_sha256, policy_image_sha256):
    require(all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
        for value in (policy_source_sha256, policy_image_sha256)), "actual policy pins required")
    original = {
        "protocol": source_file(basis, "hia/authoring/worker_terminal_failure_v1/protocol.py"),
        "native": source_file(basis, RUNTIME / "hia_worker_terminal_native.py"),
        "manager": source_file(basis, RUNTIME / "hia_worker_system_manager.py"),
        "custody": source_file(basis, RUNTIME / "hia_worker_terminal_custody.py") + "\n"
            + source_file(basis, RUNTIME / "hia_worker_system_manager_custody.py"),
    }
    start = Projection(start_code(source_file(basis, RUNTIME / "jobs.rs")))
    for before in (
        'if req.get("hia_worker_terminal") is not None and leader_drain_error is None and rc != 0:',
        'if req.get("hia_worker_terminal") is not None and "hia_terminal" in terminal and rc != 0:',
    ):
        start.patch(before, before.replace(" and rc != 0:", ":"))
    require(digest(start.selected.encode()) == START_SELECTED, "selected START differs")
    protocol = Projection(original["protocol"])
    protocol.patch('REQUEST_MAGIC=b"HHTFRQ01"', 'REQUEST_MAGIC=b"HHTURQ01"')
    protocol.patch('RESULT_MAGIC=b"HHTFRS01"', 'RESULT_MAGIC=b"HHTURS01"')
    manager = Projection(original["manager"])
    manager.patch('INSTALLED_PROFILE = "' + INSTALLATION + '"',
        'INSTALLED_PROFILE = "' + PROFILE + '"\nINSTALLATION_PROFILE = "' + INSTALLATION + '"')
    manager.patch('INSTALLED_SCOPE = "system-manager-installed-gateway-v1"',
        'INSTALLED_SCOPE = "' + SCOPE + '"')
    manager.patch('PROFILE_SCOPES = {PROFILE: SCOPE, SUDO_PROFILE: SUDO_SCOPE, INSTALLED_PROFILE: INSTALLED_SCOPE}',
        'PROFILE_SCOPES = {INSTALLED_PROFILE: INSTALLED_SCOPE}')
    manager.patch('START_SHA256 = "' + START_ORIGINAL + '"',
        'START_SHA256 = "' + START_SELECTED + '"')
    manager.patch('and config["profile"] == INSTALLED_PROFILE and config["state_root"]',
        'and config["profile"] == INSTALLATION_PROFILE and config["state_root"]')
    native = Projection(original["native"])
    native.patch('COMPILER_SHA="515c38463d19e40c88f136b70386902d5dfc9b6cc7ca8ddd2f18bee7a702aa3a"',
        'COMPILER_SHA="' + COMPILER + '"')
    native.patch('SOURCE_SHA="a39f539add17763fe3be21beab2402c70929ba93e47eeeaf9ccd07fe99960f08"',
        'SOURCE_SHA="' + policy_source_sha256 + '"')
    native.patch('IMAGE_SHA="65e07083bb99c4466ba8e939f1467345e1d8e66a54749ee6799d0c7be35fda8d"',
        'IMAGE_SHA="' + policy_image_sha256 + '"')
    native.patch('PROFILE="same-boot-native-terminal-development-v1"', 'PROFILE="' + PROFILE + '"')
    native.patch('INSTALLED_GATEWAY_PROFILE="' + INSTALLATION + '"',
        'INSTALLED_GATEWAY_PROFILE="' + PROFILE + '"')
    native.patch('COMPILER_PROFILES={\n    PROFILE:COMPILER_SHA,\n'
        '    "same-boot-native-terminal-development-v2":\n        "' + COMPILER + '",\n}',
        'COMPILER_PROFILES={PROFILE:COMPILER_SHA}')
    native.patch('"hepta.hia.worker-terminal-native-manifest.v1"',
        '"hepta.hia.worker-terminal-outcome-native-manifest.v1"')
    custody = Projection(original["custody"])
    for kind in ("request", "proof", "result"):
        custody.patch('"hepta.hia.worker-terminal-custody-' + kind + '.v1"',
            '"hepta.hia.worker-terminal-outcome-custody-' + kind + '.v1"')
    for tail in ("custody.json", "custody-proof.json", "custody.lock", "retain.bin"):
        custody.patch('"worker-terminal-' + tail + '"', '"worker-terminal-outcome-' + tail + '"')
    custody.patch('"hepta.hia.worker-terminal-original-keeper.v1"',
        '"hepta.hia.worker-terminal-outcome-original-keeper.v1"', 3)
    custody.patch('b"hepta.hia.worker-terminal-custody-binding.v1\\0"',
        'b"hepta.hia.worker-terminal-outcome-custody-binding.v1\\0"')
    custody.patch('return "hepta-terminal-"+sha(', 'return "hepta-terminal-outcome-"+sha(')
    custody.patch('value["outcome"] in (1,2,3)', 'value["outcome"] in (1,2,3,4)')
    custody.patch('b"R"', 'b"U"', 3)
    custody.patch('_INSTALLED_MANAGER_PROFILE = "' + INSTALLATION + '"',
        '_INSTALLED_MANAGER_PROFILE = "' + PROFILE + '"')
    old_setup = '''    # Same exact HIA source/image and B2 compiler. Only transport selection
    # changes; no new HIA instruction, policy result or kernel fact is invented.
    native.COMPILER_PROFILES[_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.COMPILER_PROFILES[_SUDO_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.COMPILER_PROFILES[_INSTALLED_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.PROFILE = _MANAGER_PROFILE'''
    custody.patch(old_setup, '''    require(manager.PROFILE_SCOPES == {_INSTALLED_MANAGER_PROFILE: manager.INSTALLED_SCOPE}
        and manager.INSTALLED_SCOPE == "''' + SCOPE + '''"
        and manager.INSTALLATION_PROFILE == "''' + INSTALLATION + '''",
        "fixed installed terminal manager domain differs")
    require(core.REQUEST_SCHEMA == "hepta.hia.worker-release-terminal-request.v1"
        and core.RESULT_SCHEMA == "hepta.hia.worker-release-terminal-result.v1"
        and core.PROOF_SCHEMA == "hepta.hia.worker-release-terminal-proof.v1"
        and tuple(core.MODULES) == ("hepta.hia_loaded_source", "hepta.hia_native_admission_io",
            "hepta.hia_json_preflight_native", "hepta.hia_installed_release_ledger_protocol",
            "hepta.hia_installed_release_ledger_native", "hepta.hia_installed_release_journal",
            "hepta.hia_installed_release_helper_ops"),
        "installed terminal keeper requires its original Legacy journal closure")
    # This independently compiled HIA policy consumes the original outcome.
    require(native.PROFILE == _INSTALLED_MANAGER_PROFILE
        and native.INSTALLED_GATEWAY_PROFILE == _INSTALLED_MANAGER_PROFILE
        and native.COMPILER_PROFILES == {_INSTALLED_MANAGER_PROFILE: native.COMPILER_SHA}
        and native.COMPILER_SHA == "''' + COMPILER + '''"
        and p.REQUEST_MAGIC == b"HHTURQ01" and p.RESULT_MAGIC == b"HHTURS01",
        "fixed installed terminal policy and wire domains differ")''')
    custody.patch('require(selected in (_MANAGER_PROFILE, _SUDO_MANAGER_PROFILE, _INSTALLED_MANAGER_PROFILE),',
        'require(selected == _INSTALLED_MANAGER_PROFILE,')
    projections = {"protocol": protocol, "manager": manager, "native": native, "custody": custody}
    declaration = {"schema": SCHEMA, "profile": PROFILE, "manager_scope": SCOPE,
        "installation_profile": INSTALLATION, "policy_source_sha256": policy_source_sha256,
        "policy_image_sha256": policy_image_sha256, "start": start.finish(),
        "sources": {name: value.finish() for name, value in projections.items()}}
    return declaration, {name: value.selected for name, value in projections.items()}, start.selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basis", type=Path, required=True)
    parser.add_argument("--policy-source", type=Path, required=True)
    parser.add_argument("--policy-image", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = raw_file(args.policy_source)
    image = raw_file(args.policy_image)
    require(source.startswith(b"hia-asm.v1 hepta.hia.program.v8 worker_terminal_outcome_policy_v1\n"),
        "actual independently authored HIA module required")
    declaration, selected, start = generate(args.basis, digest(source), digest(image))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, text in selected.items():
        (args.output / (name + ".py")).write_bytes(text.encode())
    (args.output / "start.py").write_bytes(start.encode())
    raw = (json.dumps(declaration, ensure_ascii=False, indent=2) + "\n").encode()
    (args.output / "hia_worker_installed_terminal.projection.json").write_bytes(raw)
    for name, value in (("source", source), ("image", image)):
        (args.output / ("hia_worker_installed_terminal_policy." + name + ".sha256")).write_bytes(digest(value).encode())
    print(json.dumps({"status": "generated", "native_execution_count": 0,
        "source_sha256": digest(source), "image_sha256": digest(image),
        "declaration_bytes": len(raw), "declaration_sha256": digest(raw),
        "start_sha256": digest(start.encode()), "whole_worker_qualified": False}, sort_keys=True))


if __name__ == "__main__":
    main()
