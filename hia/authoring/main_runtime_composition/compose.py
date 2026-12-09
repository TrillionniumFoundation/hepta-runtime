#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose distinct main Rust readers and preserve the original CI obligations."""
from pathlib import Path
import ast
import hashlib
import json
import types

HERE = "authoring/main_runtime_composition/"
PROFILE = "current-main69-hia589-v1"
RELATION_PIN = {'bytes': 25882, 'sha256': 'f80e364b55c39bb115eeb21654c96e867525413d23499d605118e1b886316ee9', 'git_blob': '7f8fe502e237ef936180f30a07e6b369fed2491a'}
CI_PIN = {"bytes": 19402, "git_blob": "50274eb5c1907c43869c4abc9e6d1b0a7505d73f",
          "sha256": "bb17ec7edc1d3df72c0f32ebb4d4932debc7dd9c3a3bbd139c0a532b66e08b38"}
CONFIG = "authoring/public_observation_composition/author_configuration.py"
CONFIG_PIN = {"bytes": 7454, "sha256": "0abc7e8a106b652d6f9d69910998824c455a10066aad54a9ab3276dd1d2689aa",
              "git_blob": "3e45512801b575dead73f0cb2e206c31ed1e56d3"}
DEPENDENCY_READER = "authoring/public_observation_composition/read_composition.py"
DEPENDENCY_READER_PIN = {"bytes": 13553,
    "sha256": "a78c8a978d4ecbfc6735c9f8f77737bec64d20da816adec693fe11916d07329f",
    "git_blob": "2407293b76c4d61ae5c6e611e49bcd9b837fbe8e"}
PREPARE = ".github/scripts/hia_native_prepare.py"
CONTROL = "authoring/main_runtime_composition/test_source.py"

# The bootstrap reader and both generated loaders execute these exact bytes.
# Keep the original preparation function bodies recoverable: the generated
# main-source layer explicitly binds regular to this descriptor-bound reader.
CAPTURE_REGULAR_SOURCE = '''\n\ndef _main_capture_regular(root, name, expected_mode=None):
    import os
    import stat
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts,
            "ordinary relative source path required")
    path = root / relative
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode),
            "ordinary source file required: " + str(name))
    require(expected_mode is None or stat.S_IMODE(before.st_mode) == expected_mode,
            "ordinary main source mode differs: " + str(name))
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = tuple(getattr(before, key) for key in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        require(stat.S_ISREG(opened.st_mode)
                and stamp == tuple(getattr(opened, key) for key in fields),
                "main source changed before descriptor capture: " + str(name))
        chunks, size = [], 0
        while size <= before.st_size:
            chunk = os.read(descriptor, min(1 << 20, before.st_size + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        raw = b"".join(chunks)
        after, selected = os.fstat(descriptor), path.lstat()
        require(len(raw) == before.st_size
                and stamp == tuple(getattr(after, key) for key in fields)
                and stamp == tuple(getattr(selected, key) for key in fields),
                "main source changed while read: " + str(name))
    finally:
        os.close(descriptor)
    return raw, stat.S_IMODE(before.st_mode)
'''


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def module(raw, path):
    value = types.ModuleType("main_rust_" + Path(path).stem)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value


_capture_namespace = {"Path": Path, "require": require}
exec(compile(CAPTURE_REGULAR_SOURCE, __file__ + ":main-capture", "exec", dont_inherit=True),
     _capture_namespace)
_capture_regular = _capture_namespace["_main_capture_regular"]


def reader(root):
    root = Path(root).resolve(strict=True)
    raw, _ = _capture_regular(root, HERE + "rust_inputs.json", expected_mode=0o644)
    require(pin(raw) == RELATION_PIN, "complete fixed main Rust source map differs")
    relation = json.loads(raw)
    path = root / HERE / "read_relation.py"
    code, _ = _capture_regular(root, HERE + "read_relation.py", expected_mode=0o644)
    require(pin(code) == relation["reader"], "complete fixed main Rust reader differs")
    result = module(code, path)
    captures = {}
    require(result.read(root, HERE + "rust_inputs.json", captures) == raw
            and result.read(root, HERE + "read_relation.py", captures) == code,
            "main Rust source changed while loading")
    result.terminal(root, captures)
    return result, relation


def source_relations(root, preparation):
    owner, relation = reader(root)
    products, product = owner.historical(root, "production", RELATION_PIN, preparation.historical_products)
    references, reference = owner.historical(root, "reference", RELATION_PIN, preparation.historical_runtime_references)
    require(product["source_pair"] == reference["source_profile"] == PROFILE,
            "new complete main source profile was not selected")
    return products, product, references, reference


def load_code(root):
    _, relation = reader(root)
    return CAPTURE_REGULAR_SOURCE + '\n\nregular = _main_capture_regular\n' + '''\n\ndef _main_runtime_reader(source):
    import types
    source = Path(source).resolve(strict=True)
    relation_path = "authoring/main_runtime_composition/rust_inputs.json"
    if not (source / relation_path).exists():
        return None
    relation_raw, relation_mode = regular(source, relation_path)
    require(pin(relation_raw) == RELATION_PIN_VALUE and relation_mode == 0o644,
            "complete fixed main Rust source relation differs")
    name = "authoring/main_runtime_composition/read_relation.py"
    raw, mode = regular(source, name)
    require(pin(raw) == READER_PIN_VALUE and mode == 0o644,
            "complete fixed main Rust reader differs")
    owner = types.ModuleType("main_runtime_rust_relation")
    owner.__file__ = str(source / name)
    exec(compile(raw, owner.__file__, "exec", dont_inherit=True), owner.__dict__)
    return owner
'''.replace("RELATION_PIN_VALUE", repr(RELATION_PIN)).replace("READER_PIN_VALUE", repr(relation["reader"]))


def prepare(raw, root):
    text = raw.decode()
    anchor = '\n\nif __name__ == "__main__":\n'
    require(text.count(anchor) == 1 and "def _main_runtime_reader(" not in text,
            "main preparation entry is ambiguous")
    inserted = load_code(root) + '''

_main_previous_products = historical_products
_main_previous_references = historical_runtime_references


def historical_products(source):
    owner = _main_runtime_reader(source)
    return (_main_previous_products(source) if owner is None else owner.historical(
        source, "production", RELATION_PIN_VALUE, _main_previous_products))


def historical_runtime_references(source):
    owner = _main_runtime_reader(source)
    return (_main_previous_references(source) if owner is None else owner.historical(
        source, "reference", RELATION_PIN_VALUE, _main_previous_references))


def main_runtime_fixture_root(source, kind):
    owner = _main_runtime_reader(source)
    return (Path(source) if owner is None else owner.fixture_root(source, kind, RELATION_PIN_VALUE))
'''.replace("RELATION_PIN_VALUE", repr(RELATION_PIN))
    current = text.replace(anchor, inserted + anchor, 1)
    require(current.replace(inserted + anchor, anchor, 1) == text, "complete preparation inverse differs")
    ast.parse(current)
    return current.encode(), {"prior": pin(raw), "current": pin(current.encode()),
        "changes": [{"before": anchor, "after": inserted + anchor, "count": 1}],
        "all_original_function_bodies_unchanged": True}


def controls(raw):
    before = '''        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            shutil.copy2(ROOT / name, self.source / name)

    def test_exact_closure_references_roundtrip_without_production_qualification(self):'''
    after = '''        fixture_root = prepare.main_runtime_fixture_root(ROOT, "reference")
        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            shutil.copy2(fixture_root / name, self.source / name)

    def test_exact_closure_references_roundtrip_without_production_qualification(self):'''
    text = raw.decode()
    require(text.count(before) == 1, "complete prior closure fixture selection differs")
    current = text.replace(before, after, 1)
    require(current.replace(after, before, 1) == text, "complete prior control inverse differs")
    tests = lambda source: {(group.name, case.name): ast.dump(case, include_attributes=False)
        for group in ast.parse(source).body if isinstance(group, ast.ClassDef)
        for case in group.body if isinstance(case, ast.FunctionDef) and case.name.startswith("test_")}
    require(tests(raw) == tests(current), "an original preparation test method changed")
    return current.encode(), {"prior": pin(raw), "current": pin(current.encode()),
        "changes": [{"before": before, "after": after, "count": 1}],
        "all_original_test_method_asts_unchanged": True}


def configuration(root):
    root = Path(root).resolve(strict=True)
    owner, relation = reader(root)
    original = root / HERE / "retained" / CONFIG
    raw = owner.read(root, original.relative_to(root).as_posix(), {})
    require(pin(raw) == CONFIG_PIN, "complete original configuration author differs")
    anchor = "\n\ndef verify_selected(runtime):\n"
    # The loader is identical to the preparation loader. Its local wrapper
    # keeps the configuration owner's existing 0644 mode requirement.
    loader = load_code(root).replace("def _main_runtime_reader(source):", "def _main_config_reader(source):")
    loader = loader.replace("    import types\n", "    import types\n    import hashlib\n")
    loader = loader.replace("    source = Path(source).resolve(strict=True)\n", '''    source = Path(source).resolve(strict=True)
    def regular(base, name):
        return _main_capture_regular(base, name, expected_mode=0o644)
    def pin(raw):
        return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\\0" + raw).hexdigest()}
''')
    inserted = loader + '''

_main_previous_derive = derive


def derive(runtime):
    owner = _main_config_reader(runtime)
    return (_main_previous_derive(runtime) if owner is None else owner.configuration(
        runtime, RELATION_PIN_VALUE, _main_previous_derive, PINS,
        RETAINED, RETAINED_PROOF, AUTHOR, RUST))
'''.replace("RELATION_PIN_VALUE", repr(RELATION_PIN))
    text = raw.decode()
    require(text.count(anchor) == 1, "complete original configuration entry differs")
    current = text.replace(anchor, inserted + anchor, 1)
    require(current.replace(inserted + anchor, anchor, 1) == text,
            "complete original configuration author inverse differs")
    ast.parse(current)
    target = root / CONFIG
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(current)
    target.chmod(0o644)
    changed = module(current.encode(), target)
    generated, proof = changed.derive(root)
    output = root / "native/public_observation_config_validation.hepta"
    require(output.read_bytes() == generated, "main source relation changed the actual HIA validator")
    proof_path = root / "native/public_observation_config_validation_composition.json"
    proof_path.write_bytes(encoded(proof))
    proof_path.chmod(0o644)
    return {"prior": pin(raw), "current": pin(current.encode()),
        "changes": [{"before": anchor, "after": inserted + anchor, "count": 1}],
        "all_original_configuration_function_bodies_unchanged": True,
        "actual_hia_validator_unchanged": pin(generated), "composition": pin(encoded(proof))}


def ci(raw, root):
    data = (Path(root) / HERE / "ci_inputs.json").read_bytes()
    require(pin(data) == CI_PIN, "complete incoming CI relation differs")
    value = json.loads(data)
    text = raw.decode()
    current = text
    for row in value["changes"]:
        require(row["count"] == current.count(row["before"]) == 1, "incoming CI insertion is ambiguous")
        current = current.replace(row["before"], row["after"], 1)
    inverse = current
    for row in reversed(value["changes"]):
        require(inverse.count(row["after"]) == 1, "incoming CI inverse is ambiguous")
        inverse = inverse.replace(row["after"], row["before"], 1)
    require(inverse == text and current.count("      - name: Release MCP replies under stderr backpressure\n") == 2,
            "original two CI backpressure obligations were not retained")
    return current.encode(), {"prior": pin(raw), "current": pin(current.encode()),
        "incoming_relation": CI_PIN, "changes": value["changes"], "whole_prior_ci_inverse_exact": True}


def qualification_input(root, name, expected):
    owner, relation = reader(root)
    groups = [kind for kind, group in relation["groups"].items() if name in group["files"]]
    require(len(groups) == 1, "changed qualification input is outside the complete main Rust groups")
    selected = owner.selected(root, groups[0], RELATION_PIN)
    require(selected is not None, "complete current qualification Rust tuple differs")
    original = selected[4][name]
    require(owner.identity(original) == expected, "complete qualification preimage differs")
    owner.terminal(selected[0], selected[-1])
    return original


def dependencies(root):
    root = Path(root)
    original = (root / HERE / "retained" / DEPENDENCY_READER).read_bytes()
    require(pin(original) == DEPENDENCY_READER_PIN, "complete original observation dependency reader differs")
    before = '''    for name, expected in value["qualification_input_files"].items():
        require(pin(read(root, name)) == expected, "complete qualification source differs: " + name)
'''
    after = '''    for name, expected in value["qualification_input_files"].items():
        raw = read(root, name)
        if pin(raw) != expected:
            adapter = module(root, "authoring/main_runtime_composition/compose.py")
            raw = adapter.qualification_input(root, name, expected)
        require(pin(raw) == expected, "complete qualification source differs: " + name)
'''
    text = original.decode()
    require(text.count(before) == 1, "complete observation dependency selection is ambiguous")
    current = text.replace(before, after, 1)
    require(current.replace(after, before, 1) == text, "complete original observation dependency inverse differs")
    ast.parse(current)
    (root / DEPENDENCY_READER).write_text(current)
    return {"prior": pin(original), "current": pin(current.encode()),
        "changes": [{"before": before, "after": after, "count": 1}],
        "all_original_dependency_members_and_pins_retained": True,
        "complete_main_rust_tuple_required_for_each_changed_reference": True,
        "historical_pass_relabelled": False}


def extend_authority_relation(root, relation):
    proof = dependencies(root)
    prior = {key: proof["prior"][key] for key in ("bytes", "sha256")}
    current = {key: proof["current"][key] for key in ("bytes", "sha256")}
    row = relation["files"][DEPENDENCY_READER]
    if row["current"] == prior:
        row["changes"].extend(proof["changes"])
        row["current"] = current
    else:
        require(row["current"] == current and row["changes"][-1:] == proof["changes"],
                "authority/main dependency source layers differ")
    raw = (Path(root) / DEPENDENCY_READER).read_text()
    for change in reversed(row["changes"]):
        require(raw.count(change["after"]) == change["count"] == 1,
                "complete composed authority dependency inverse differs")
        raw = raw.replace(change["after"], change["before"], 1)
    require({key: pin(raw.encode())[key] for key in ("bytes", "sha256")} == row["prior"],
            "complete original authority dependency source differs")
    relation["current_main_dependency_source_relation"] = {
        "profile": PROFILE, "complete_rust_relation": RELATION_PIN,
        "whole_original_dependency_reader_inverse_exact": True,
        "historical_qualification_transferred": False}
    return relation


def verify_programs(root):
    root = Path(root)
    owner, _ = reader(root)
    captures = {}
    raw = owner.read(root, HERE + "ADMISSION_PROGRAMS.json", captures)
    value = json.loads(raw)
    require(value["schema"] == "hepta.runtime.main-admission-programs.v1"
            and value["source_baseline"] == "d797ecf77dc96d092ab28ad8f632d2a6586ca11f"
            and value["incoming_main"] == "69b34953bc4fd3bedc2170374a993df08c2fad69"
            and value["whole_original_source_inverse_exact"] is True
            and value["historical_qualification_transferred"] is False,
            "complete main admission program scope differs")
    require(set(value["files"]) == {
        "authoring/current_compiler_master/author_admission.py",
        "authoring/current_authority_profile/author_profile.py", CONFIG, DEPENDENCY_READER,
        ".github/scripts/test_hia_native_prepare.py", ".github/workflows/ci.yml",
        "scripts/hia_native_route_registry.py"},
        "complete main admission program inventory differs")
    for name, row in value["files"].items():
        current = owner.read(root, name, captures)
        require(pin(current) == row["current"], "complete main admission program changed: " + name)
        prior = current.decode()
        for change in reversed(row["changes"]):
            require(prior.count(change["after"]) == change["count"] == 1,
                    "complete main admission program inverse is ambiguous: " + name)
            prior = prior.replace(change["after"], change["before"], 1)
        require(pin(prior.encode()) == row["prior"], "complete main admission program preimage differs: " + name)
        replay = prior
        for change in row["changes"]:
            require(replay.count(change["before"]) == 1, "complete main admission replay is ambiguous: " + name)
            replay = replay.replace(change["before"], change["after"], 1)
        require(replay.encode() == current, "complete main admission program replay differs: " + name)
    owner.terminal(root, captures)
    return pin(raw)


def paths(root):
    root = Path(root)
    names = {path.relative_to(root).as_posix() for path in (root / HERE).rglob("*") if path.is_file()}
    names.update({CONFIG, DEPENDENCY_READER, "native/public_observation_config_validation_composition.json",
                  "tests/check_mcp_diagnostic_backpressure.py"})
    return names
