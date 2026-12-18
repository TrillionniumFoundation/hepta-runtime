#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author current 137-name HIA policy; full Tool declarations stay runtime input."""
from __future__ import annotations
import argparse, ast, hashlib, json, os, re, stat, subprocess, sys, types
from pathlib import Path

TARGET = {"commit": "17b655c42f2b6c06eed118d12d8e0dd7896eeea6", "tree": "21745b67a0a957c31bf5f3677355968c9cfb659b"}
HEPTA = {"commit": "03b2e88c5c4b512d72331cc9870909ef59ea5556", "tree": "fba47fd1fb257411a68c8f3f0ae3f29716151ae4"}
BASE = "hia/tests/hia_native/catalog_policy_ci/source/"
PINS = {
    "src/mcp/server.rs": (192431, "7165f644f031227cc10880d45140191d6c60f1c19b98415dc8eca742504b73a2"),
    "src/mcp/hia_contract.rs": (20116, "1bcec1bda6c83771af8fb2258b61482b6a4c91112bcfa78e91800197593af02a"),
    "src/mcp/hia_tool_catalog.json": (440719, "ebe67b7bc4c853efd66c2e33a22a927ffd84b0779bc5d80fee450500fd82d106"),
    BASE + "author_catalog_policy.py": (7611, "bd5d54b0f76ac0d7c97d29d72c5d3da7f37f1bdf71fcafca5ac131d265051e02"),
    BASE + "catalog_policy.pseudo": (21524, "e89f5df50639c80c9ef32416aa009d62b9e0e9ce051c38609cbd2dec7875ad1b"),
    BASE + "declarations.json": (887756, "1b2d78f06d17f87bca4a0b1a21e02d0bc74f40567f75b1d3bf31cb6d4648532e"),
}

def need(value, message):
    if not value: raise ValueError(message)

def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def stamp(info):
    return tuple(getattr(info, name) for name in
        ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))

def physical(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, "canonical source required")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "single ordinary source required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        need(stamp(os.fstat(fd)) == stamp(before), "source changed before read")
        pieces, size = [], 0
        while True:
            block = os.read(fd, 1 << 20)
            if not block: break
            size += len(block)
            need(size <= before.st_size, "source grew during capture")
            pieces.append(block)
        need(size == before.st_size and stamp(os.fstat(fd)) == stamp(before)
             and stamp(path.lstat()) == stamp(before), "source changed during capture")
        return b"".join(pieces), stamp(before)
    finally: os.close(fd)

def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args], timeout=30)

def source_tree(root, expected):
    need({"commit": git(root, "rev-parse", "HEAD").decode().strip(),
          "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()} == expected, "exact source tuple required")
    need(not git(root, "status", "--porcelain=v1", "--untracked-files=all"), "clean source required")
    rows = {}
    for entry in git(root, "ls-tree", "-rz", "HEAD").split(b"\0"):
        if not entry: continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        need(kind == "blob" and mode in ("100644", "100755"), "ordinary Git source required")
        path = name.decode(); raw, identity = physical(root / path)
        need(stat.S_IMODE(identity[2]) == int(mode[-3:], 8), "physical Git mode differs: " + path)
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        need(actual == oid, "physical source differs from exact Git: " + path)
        rows[path] = {**pin(raw), "git_blob": oid, "git_mode": mode, "physical_identity": identity}
    need(rows, "complete nonempty source required")
    return rows

def array(source, name):
    matches = list(re.finditer(r"const " + re.escape(name) + r": &\[&str\] = &\[(.*?)\n\];", source, re.S))
    need(len(matches) == 1, "one complete classification array required: " + name)
    body = re.sub(r"//[^\n]*", "", matches[0][1])
    names = re.findall(r'"([a-z][a-z0-9_]*)"', body)
    rest = re.sub(r'"[a-z][a-z0-9_]*"', "", body)
    need(not rest.strip(" \t\r\n,") and len(names) == len(set(names)), "classification syntax or uniqueness differs")
    return names

def names_from(captured):
    source = captured["src/mcp/server.rs"].decode()
    starts = list(re.finditer(r"(?m)^\t#\[tool\(", source)); names = []
    for i, start in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(source)
        found = re.search(r"(?m)^\tasync fn ([a-z][a-z0-9_]*)\(", source[start.end():end])
        need(found is not None, "complete registered declaration body required")
        names.append(found[1])
    need(len(names) == len(set(names)) == 137, "complete 137-declaration domain required")
    names.sort(); prior = json.loads(captured[BASE + "declarations.json"])
    old_names = [json.loads(raw)["name"] for raw in prior["raw_tool_wires"]]
    need(len(old_names) == len(set(old_names)) == 136
         and set(names) - set(old_names) == {"hia_slot_status"}
         and set(old_names) <= set(names), "exact 136-to-137 declaration successor required")
    runtime = array(source, "RUNTIME_TOOL_NAMES"); weights = array(source, "WEIGHT_WORKER_TOOL_NAMES")
    catalog = json.loads(captured["src/mcp/hia_tool_catalog.json"])
    hia = [row["name"] for row in catalog["tools"]]
    contract = captured["src/mcp/hia_contract.rs"].decode(); marker = 'pub(super) const TOOLS: &[&str] = &['
    need(contract.count(marker) == 1, "one current HIA public contract required")
    current_hia = re.findall(r'"([a-z][a-z0-9_]*)"', contract.split(marker, 1)[1].split("];", 1)[0])
    need(len(hia) == len(set(hia)) == 12 and hia == current_hia, "exact current 12-tool HIA contract required")
    for group in (runtime, weights, hia): need(set(group) <= set(names), "classification leaves declaration domain")
    need(set(runtime) - set(prior["runtime_tool_names"]) == {"hia_slot_status"}
         and set(prior["runtime_tool_names"]) <= set(runtime)
         and set(hia) - set(prior["hia_tool_names"]) == {"hia_slot_status"}
         and set(prior["hia_tool_names"]) <= set(hia)
         and weights == prior["weight_tool_names"], "classification changed beyond slot declaration")
    return {"schema": "hepta.runtime.catalog-name-classifications.current137.v1",
        "target_commit": TARGET["commit"], "tool_names": names,
        "runtime_tool_names": runtime, "weight_tool_names": weights, "hia_tool_names": hia}

def transform(raw, edits):
    text = raw.decode()
    for before, after in edits:
        need(before != after and text.count(before) == 1, "one complete original transform context required")
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(edits):
        need(inverse.count(after) == 1, "one complete inverse context required")
        inverse = inverse.replace(after, before, 1)
    need(inverse.encode() == raw, "whole original source inverse differs")
    return text.encode(), {"original": pin(raw), "current": pin(text.encode()),
        "changes": edits, "whole_original_source_inverse_exact": True}

def derive(captured):
    names = names_from(captured)
    pseudo, pseudo_relation = transform(captured[BASE + "catalog_policy.pseudo"], [
        ("if ordinal >= 136 or get(w, node(tool)) != 6:", "if ordinal >= 137 or get(w, node(tool)) != 6:"),
        ("if ordinal != 136:", "if ordinal != 137:")])
    original_input = '''    asset_raw = (source / "declarations.json").read_bytes()
    asset = json.loads(asset_raw)
    assert set(asset) == {"schema", "target_commit", "raw_tool_wires", "runtime_tool_names", "weight_tool_names", "hia_tool_names"}
    assert asset["target_commit"] == TARGET
    tools = [json.loads(value) for value in asset["raw_tool_wires"]]
    names = [tool["name"] for tool in tools]
    assert len(names) == 136 and names == sorted(set(names))
'''
    current_input = '''    asset_raw = (source / "CURRENT_NAMES.json").read_bytes()
    asset = json.loads(asset_raw)
    assert set(asset) == {"schema", "target_commit", "tool_names", "runtime_tool_names", "weight_tool_names", "hia_tool_names"}
    assert asset["schema"] == "hepta.runtime.catalog-name-classifications.current137.v1"
    assert asset["target_commit"] == TARGET
    names = asset["tool_names"]
    assert len(names) == 137 and names == sorted(set(names))
'''
    author, author_relation = transform(captured[BASE + "author_catalog_policy.py"], [
        ('TARGET = "d3d75c30719db966b004756f610007a7c723729e"', 'TARGET = "' + TARGET["commit"] + '"'),
        (original_input, current_input),
        ('assert len(asset["hia_tool_names"]) + len(FROZEN_REA) == 17',
         'assert len(asset["hia_tool_names"]) + len(FROZEN_REA) == 18'),
        ('"hepta.runtime.catalog-policy-author.v1"', '"hepta.runtime.catalog-policy-author.current137.v1"'),
        ('"declarations_sha256": hashlib.sha256(asset_raw).hexdigest()',
         '"classifications_sha256": hashlib.sha256(asset_raw).hexdigest()'),
        ('"module": "runtime_catalog_policy"', '"module": "runtime_catalog_policy_current137"')])
    ast.parse(pseudo); compile(author, "author_current_policy.py", "exec", dont_inherit=True)
    return names, pseudo, author, {"policy": pseudo_relation, "author": author_relation}

def main():
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    runtime, hepta, output = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True), args.output.absolute()
    need(sys.flags.optimize == 0 and not output.exists() and output.parent.resolve(strict=True) == output.parent,
         "enabled original assertions and fresh canonical output required")
    before_runtime, before_hepta = source_tree(runtime, TARGET), source_tree(hepta, HEPTA)
    captured = {}
    for name, (size, sha) in PINS.items():
        raw, identity = physical(runtime / name)
        need(pin(raw) == {"bytes": size, "sha256": sha}, "complete exact source input differs: " + name)
        captured[name] = raw
    names, pseudo, author, relation = derive(captured)
    output.mkdir(mode=0o700)
    source = output / "source"; source.mkdir()
    (source / "CURRENT_NAMES.json").write_bytes(encode(names))
    (source / "catalog_policy.pseudo").write_bytes(pseudo)
    author_path = source / "author_current_policy.py"; author_path.write_bytes(author)
    module = types.ModuleType("_captured_current137_catalog_author"); module.__file__ = str(author_path)
    exec(compile(author, str(author_path), "exec", dont_inherit=True), module.__dict__)
    proof = module.generate(hepta, source, output / "native")
    need(physical(author_path)[0] == author and physical(source / "catalog_policy.pseudo")[0] == pseudo
         and physical(source / "CURRENT_NAMES.json")[0] == encode(names), "author inputs changed after generation")
    for name, raw in captured.items():
        need(physical(runtime / name)[0] == raw, "current source changed during authoring: " + name)
    need(source_tree(runtime, TARGET) == before_runtime and source_tree(hepta, HEPTA) == before_hepta,
         "complete physical source changed during authoring")
    report = {"schema": "hepta.runtime.current137-hia-catalog-source.v1", "status": "SOURCE_AUTHOR_PASS",
        "runtime_source": TARGET, "hepta_source": HEPTA, "inputs": {name: pin(raw) for name, raw in captured.items()},
        "tool_names": 137, "hia_tool_names": 12, "added_tool_names": ["hia_slot_status"],
        "whole_original_source_inverses": relation, "generated": proof,
        "native_interface_consumes_tool_declarations_at_runtime": True, "expected_result_wire_used": False,
        "precomputed_tool_metadata_used": False, "full_current_rust_metadata_observed": False,
        "native_calls": 0, "public_route_qualified": False, "whole_runtime_replaced": False,
        "complete_source_bytes_and_physical_identities_unchanged": True}
    (output / "REPORT.json").write_bytes(encode(report))
    print(json.dumps({key: report[key] for key in ("status", "tool_names", "hia_tool_names", "native_calls")}, sort_keys=True), flush=True)

if __name__ == "__main__": main()
