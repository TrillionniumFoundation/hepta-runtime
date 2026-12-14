#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read the actual current authority captures without executing native code.

The frozen serial, Rust, registry, packing, controller, kernel and transport
validators retain their complete semantic bodies. Explicit adapters identify
the actual current cold compiler and the actual fork receipts. No historical
bootstrap, command line, source manifest or execution receipt is fabricated.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import stat
import struct
import sys
import types

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_images as support
import qualify_clear as clear

HERE = support.HERE
REF, CASE = support.REFERENCE, support.CASE
RET = "tests/hia_native/public_authority_ci/authority-retained"
pin, read, require, encode = (getattr(support, n) for n in ("pin", "read", "require", "encode"))
RUNTIME = {"commit": "d8275b3f254b7124118fec6c701e1814ff723456",
           "tree": "2fab92e2497762c6eea538a31fc1200ae3791fd3"}
HEPTA = {"commit": "d5e29598a4834e65e283099c20b3cfb6cb69c0e2",
         "tree": "c676011df0d5e6edf312fffcc1f7d4927582d47e"}
COMPILER = {"bytes": 645560, "sha256": "0cd520f5960a879313d4f93c760b00db5ca73988d41b30b1cc4ee8c66014dad2"}
ADMISSION = {"bytes": 1383872, "sha256": "78e8a4121f5d2d44c094a8bd3982e2370ee72e824ab87bea5eb72aef8205a8e0"}
PROFILE_SHA = "e3a69707b5449acdaedeaeed0bf9d2b2a04e330c7e4f8afb915dca2a0c6f1212"
PACKER_SHA = "28709cac590e2f18124d1847426f7e71edb602dea0d4fce6f2c0704c39432c96"
PROVENANCE_SHA = "7cd7aba756cf34367f8b989ee92610e7f6ae0649a1ededfc3a935a818a725d07"
FIXTURE = {"bytes": 22191, "sha256": "a30e8ad9abcbbf9cdd39bb0a783ad8285823baa8fe8206c0af0a94dfa805be67"}
REPORTS = {
    "serial": {"bytes": 41518, "sha256": "19778fadf6439fb69eed6551202070403d05955df7868700a734189d8a4d7c2c"},
    "packing": {"bytes": 65986, "sha256": "755ba47c4961b8773993a1c9f654c81c2dbc0c233a44e272a70528a2787072f3"},
    "os": {"bytes": 34239, "sha256": "29b34d08a4605771729a0aca86ec362c37d566bab307fac153ad6e18674b2dfc"},
    "clear": {"bytes": 28521, "sha256": "270a73d07b638aff1e7c49c87bf6599fcd28cc5044a603a1200f0f143e82c9e2"},
    "cache": {"bytes": 31886, "sha256": "aa7e850e5724832ea6368aad1de3478bea0cd86d0d8dbc5b46dc089c82b48e7f"},
    "controller": {"bytes": 81604, "sha256": "12c84483b022c61df5630a86bcf4e607596ddb0db2fb18e877bbc51470e11ef7"},
    "reference": {"bytes": 132139, "sha256": "a2d7c4a50433de2b3c6e54a468d9ee1d12d621f6559855b782d2e3f945a66206"},
}


def document(path):
    return json.loads(read(path))


def reports(capture):
    result = {}
    for name, expected in REPORTS.items():
        raw = read(capture / "reports" / (name + ".json"))
        require(pin(raw) == expected, "actual independent qualification changed: " + name)
        result[name] = json.loads(raw)
    return result


def source_evidence(source, expected_sha=None):
    source = Path(source).absolute()
    raw = read(source.parent / "SOURCE.json")
    if expected_sha is not None:
        require(pin(raw)["sha256"] == expected_sha, "current physical source contract changed")
    value = json.loads(raw)
    require(value["schema"] == "hepta.runtime.current-authority-reader-source.v1"
            and value["runtime"] == RUNTIME and value["compiler"] == HEPTA,
            "explicit current source tuple differs")
    common = sys.modules["common"]
    actual = common.tree_files(source)
    require(actual == value["files"], "complete relocated current source closure differs")
    require(common.tree_files(source.parent / "reader-author") == value["reader_author"],
            "complete current reader author source changed")
    phases = reports(source.parent)
    require(common.tree_files(source.parent / "cache-source")
            == phases["controller"]["actual_prior_products"]["source-view"],
            "complete actual cache qualification source view changed")
    require(common.tree_files(source.parent / "controller-source") == phases["controller"]["source_view"],
            "complete actual eight-group controller source view changed")
    os_sources = {name.split("/source-view/", 1)[1]: {**row, "mode": 0o644}
                  for name, row in phases["os"]["source_view"].items() if "/source-view/" in name}
    require(os_sources and common.tree_files(source.parent / "os-source") == os_sources,
            "complete actual loader/transport source view changed")
    require(pin(read(source / "native/caller_owner_export_profile.json"))["sha256"] == PROFILE_SHA,
            "actual current authority profile changed")
    original = sys.modules["hia_native_owner_export_reference"].evidence(source)
    return {"pins_sha256": pin(raw)["sha256"], "files": value["files"], "original": original}


def derived_original_build(capture, original_source):
    reference = reports(capture)["reference"]
    require(reference["status"] == "COMPLETE_ORIGINAL_RUST_DIFFERENTIAL_PASS"
            and reference["fresh_original_build"] is True
            and reference["original_rows"] == 243
            and reference["original_function_substitution"] is False
            and reference["prior_executable_or_fixed_outputs_reused"] is False,
            "actual original Rust construction does not qualify this capture")
    common = sys.modules["common"]
    workspace = {n: {k: row[k] for k in ("bytes", "sha256")}
                 for n, row in common.tree_files(capture / "original/workspace").items()}
    prefix = CASE + "/reference/"
    references = {n[len(prefix):]: row for n, row in
                  original_source["original"]["source_inputs"]["files"].items() if n.startswith(prefix)}
    binary = reference["actual_original_executable"]
    return {"schema": "hepta.runtime.current-authority-original-build-index.v1",
            "derived_from_actual_qualification": REPORTS["reference"],
            "execution_receipt": False, "fresh_build": True, "locked": True,
            "binary_sha256": binary["sha256"], "binary_bytes": binary["bytes"],
            "binary_after_replay_sha256": binary["sha256"], "workspace_sources": workspace,
            "reference_sources": references, "original_function_substitution": False,
            "actual_request_context": True, "observed_stdio_fallback_input": True}


def current_context(capture):
    admission = read(capture / "compiler/COMPILER_ADMISSION.json")
    compiler = read(capture / "compiler/compiler.image.bin")
    require(pin(admission) == ADMISSION and pin(compiler) == COMPILER,
            "complete actual current compiler admission or image changed")
    admitted = json.loads(admission)
    require(admitted["original_complete_admission_executed"] is True
            and admitted["compiler"] == COMPILER and admitted["cold_limits"]["source_count"] == 1911,
            "complete actual current cold admission domain differs")
    source_rows = admitted["source_inputs"]
    common = sys.modules["common"]
    expected = {name: {"bytes": row["bytes"], "sha256": row["sha256"],
                       "mode": 0o755 if row["mode"] == "100755" else 0o644}
                for name, row in source_rows.items()}
    require(common.tree_files(capture / "compiler-source") == expected,
            "complete actual current compiler source bytes or modes differ")
    for name, row in source_rows.items():
        raw = read(capture / "compiler-source" / name)
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["git_blob"],
                "actual current compiler Git source blob differs")
    dependency = {**HEPTA, "admission": ADMISSION, "native_cold_source_count": 1911}
    for name in ("serial", "packing", "os", "cache", "controller"):
        row = reports(capture)[name]
        require(row["compiler"] == dependency and row["runtime_source"] == RUNTIME,
                "qualified actual compiler/runtime tuple differs: " + name)
    return compiler, dependency


def original_ast(raw, name):
    return next(node for node in ast.parse(raw).body
                if isinstance(node, ast.FunctionDef) and node.name == name)


def load(capture, source_sha):
    """Admit and preload every source before activating the original guard."""
    capture = Path(capture).absolute()
    profile = document(Path(__file__).resolve().parent / "READONLY_INPUTS.json")
    require(profile["schema"] == "hepta.runtime.current-authority-reader-inputs.v1",
            "reader original input profile differs")
    originals = {}
    for name, expected in profile["files"].items():
        raw = read(capture / "reader-sources" / name)
        require(pin(raw) == {k: expected[k] for k in ("bytes", "sha256")},
                "complete original reader input differs: " + name)
        originals[name] = raw

    def module(name, relative, raw=None):
        return support.module(name, capture / "reader-sources" / relative,
                              originals[relative] if raw is None else raw)

    common = module("common", REF + "/" + CASE + "/common.py")
    module("cases", REF + "/" + CASE + "/cases.py")
    custody = module("custody", REF + "/" + CASE + "/custody.py")
    module("hia_native_owner_export_reference", REF + "/scripts/hia_native_owner_export_reference.py")
    common.source_evidence = source_evidence
    layout = module("hia_native_authority_layout", REF + "/scripts/hia_native_authority_layout.py")
    entropy_name = RET + "/scripts/hia_native_entropy_qualification.py"
    entropy_raw, entropy_relation = clear.derive(originals[entropy_name], [
        ("from hia_native_build import HEPTA_COMMIT", "HEPTA_COMMIT = " + repr(HEPTA["commit"]))])
    entropy = module("hia_native_entropy_qualification", entropy_name, entropy_raw)

    qname = RET + "/scripts/hia_native_authority_qualification.py"
    changes = [
        ("from hia_native_build import HEPTA_COMMIT", "HEPTA_COMMIT = " + repr(HEPTA["commit"])),
        ('PROFILE_SHA = "1bc46dd775110425c5350efa66cc1ccef3d393cd190a335e6717e013b369e367"',
         'PROFILE_SHA = "' + PROFILE_SHA + '"'),
        ('PACKER_SHA = "ca5dc6711aa8e9d74de0b3972f8f7ea325a515dbf39166406365332ec18f5d3f"',
         'PACKER_SHA = "' + PACKER_SHA + '"'),
        ('PROVENANCE_SHA = "4ddfde3bab2de9fea4869fa75f9f5e177023fa900f37f59080575a33b9165880"',
         'PROVENANCE_SHA = "' + PROVENANCE_SHA + '"'),
        ('"workspace_capacity": 32 << 20, "qualification": "development_fixed_point", "standalone": None}',
         '"workspace_capacity": 32 << 20, "qualification": "original_native_cold_admission", "standalone": None, "buffer_profile": "standard"}'),
        ("'e7fd77ba95a5f8ad13de09e1e06455437002b8305b5533b4f9ba9d7a97ed632d' if index == 7",
         repr(FIXTURE["sha256"]) + " if index == 7"),
        ("row['image_bytes'] == 22396", "row['image_bytes'] == 22191"),
    ]
    qraw, qrelation = clear.derive(originals[qname], changes)
    unchanged = ("composition_artifacts", "controller_evidence", "kernel_evidence",
                 "transport_evidence", "wire_vectors", "packer_evidence")
    for name in unchanged:
        require(ast.dump(original_ast(qraw, name), include_attributes=False)
                == ast.dump(original_ast(originals[qname], name), include_attributes=False),
                "complete original semantic validator changed: " + name)
    q = module("_current_actual_authority_validation", qname, qraw)
    q.compilation_context = lambda build_root, compiler_sha: current_context(build_root.parent)
    original_compiled = q._compiled

    # The original pure projection is used intact, including its complete
    # inverse and all seven original capacity declarations.
    projection_name = "scripts/public_current_member_compiler.py"
    projection = types.ModuleType("_current_actual_manifest_projection")
    projection.__dict__.update(copy=copy)
    nodes = []
    for node in ast.parse(originals[projection_name]).body:
        if isinstance(node, ast.Assign) and any(isinstance(n, ast.Name) and
                n.id in ("BUFFER_PROFILES", "CAPACITIES", "ABI") for n in node.targets):
            nodes.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in ("require", "project_manifest"):
            nodes.append(node)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), projection_name, "exec"), projection.__dict__)

    def compiled(root, build_root, source_name, name, source, image, compiler, dependency, artifacts):
        folder = build_root / "modules" / name
        old = document(folder / "current-native.original.json")
        require(document(folder / "manifest.json") == projection.project_manifest(old, "standard"),
                "complete actual cold-manifest inverse differs")
        original_compiled(root, build_root, source_name, name, source, image, compiler, dependency, artifacts)
        custody.compile_receipt(build_root.parent, folder.relative_to(build_root.parent),
                                "module", compiler, source, "module.image.bin", "flat-x86-64")
        artifacts[(folder / "current-native.original.json").relative_to(build_root).as_posix()] = pin(read(folder / "current-native.original.json"))["sha256"]
    q._compiled = compiled

    reader_name = REF + "/" + CASE + "/reader.py"
    reader_raw = originals[reader_name]
    old_header = reader_raw.decode().split("def read_capture(capture,source_root,pins_sha):\n", 1)[1].split(
        "    # Reject source/registry/original custody changes", 1)[0]
    new_header = (
        "    capture=Path(capture).absolute();source=source_evidence(source_root,pins_sha)\n"
        "    index=document(capture/'CAPTURE.json')\n"
        "    require(index['schema']=='hepta.runtime.current-authority-capture.v1' and index['source_contract_sha256']==pins_sha,'explicit current capture identity')\n"
        "    actual=tree_files(capture);actual.pop('CAPTURE.json',None);require(actual==index['files'],'complete capture tree changed')\n"
        "    require(source_evidence(capture/'source',pins_sha)==source,'relocated current source closure differs')\n"
        "    labels={'native-replay','legacy-replay','kernel-replay','rustc-version','cargo-version','cargo-build','cargo-metadata','original-replay','original-legacy','original-kernel'}\n"
        "    require(set(tree_files(capture/'processes'))=={name+'.'+suffix for name in labels for suffix in ('json','stdout','stderr')},'exact actual process inventory')\n"
        "    validate_current_indices(capture,source)\n")
    reader_changes = [
        (old_header, new_header),
        ("        argv=outer['command'];manifest=Path(argv[argv.index('--manifest')+1])\n",
         "        manifest=actual_kernel_manifest(capture)\n"),
        ("'schema':'hepta.runtime.owner-export-evidence.v2'", "'schema':'hepta.runtime.current-authority-evidence.v1'"),
    ]
    reader_derived, reader_relation = clear.derive(reader_raw, reader_changes)
    for name in ("native_evidence", "original_evidence", "attributed", "process"):
        require(ast.dump(original_ast(reader_raw, name), include_attributes=False)
                == ast.dump(original_ast(reader_derived, name), include_attributes=False),
                "original native/original/process body changed: " + name)
    reader = module("reader", reader_name, reader_derived)
    original_process = reader.process

    def process(root, label):
        if label not in ("native-replay", "legacy-replay", "kernel-replay"):
            return original_process(root, label)
        row = document(root / "processes" / (label + ".json"))
        short = label.removesuffix("-replay")
        phase = reports(root)
        expected = (phase["packing"]["kernel_process"] if short == "kernel" else
                    next(p for p in phase["serial"]["processes"] if p["label"] == short))
        require(row == expected and row["schema"] == "hepta.runtime.current-authority-process.v1"
                and row["label"] == short and row["transport"] == "fork-inherited-actual-current-native-owner",
                "actual current fork receipt changed")
        require(row["returncode"] == 0 and row["timed_out"] is False
                and row["owned_group_cleanup_attempted"] is True and row["timeout_seconds"] == 60
                and type(row["elapsed_ns"]) is int and 0 < row["elapsed_ns"] <= 61_000_000_000
                and type(row["pid"]) is int and row["pid"] > 1 and row["pgid"] == row["pid"]
                and type(row["parent_pid"]) is int and row["parent_pid"] > 1,
                "actual fork process ownership/deadline differs")
        for stream in ("stdout", "stderr"):
            require(pin(read(root / "processes" / (label + "." + stream))) == row[stream],
                    "complete actual fork stream changed")
        return row

    def validate_indices(root, source):
        require(document(root / "original-build.json") == derived_original_build(root, source),
                "derived current Rust artifact index differs from actual qualification")
        rows = reports(root)
        for row in rows.values():
            require("error" not in row, "retained independent qualification failed")
        require(document(root / "native-build.json")["execution_receipt"] is False,
                "derived current native index cannot claim a historical process")
    reader.validate_current_indices = validate_indices
    reader.process = process
    reader.actual_kernel_manifest = lambda root: Path(document(root / "native-build.json")["actual_kernel_manifest"])

    def serial_modules(root):
        phase = reports(root)["serial"]
        compiler, dependency = current_context(root)
        profile = document(root / "source/native/caller_owner_export_profile.json")
        graph = document(root / "serial-build/candidate-graph.json")
        require(pin(read(root / "serial-build/candidate-graph.json"))["sha256"]
                == phase["results"]["native"]["loaded"]["graph_manifest_sha256"],
                "actual serial graph changed")
        require(graph["profile"] == profile["members"] and len(graph["members"]) == 9,
                "actual serial graph source/capability table differs")
        members = []
        for number, row in enumerate(profile["members"]):
            relative = graph["members"][number]["manifest"]
            require(relative.startswith("compiler/modules-build/"), "actual serial module escaped its build")
            folder = root / "serial-build" / relative.removeprefix("compiler/")
            raw = read(folder); manifest = json.loads(raw); directory = folder.parent
            original = document(directory / "manifest.json")
            require(manifest == projection.project_manifest(original, "standard")
                    and pin(raw)["sha256"] == graph["members"][number]["manifest_sha256"],
                    "actual serial manifest complete inverse differs")
            source, image = read(directory / manifest["source"]), read(directory / manifest["image"])
            require(source == read(root / "source" / row["source"])
                    and pin(image) == {"bytes": row["image_bytes"], "sha256": row["image_sha256"]},
                    "actual serial source or native image changed")
            custody.compile_receipt(root, directory.relative_to(root), "module", compiler, source,
                                    "module.image.bin", "flat-x86-64")
            require(document(directory / "build.json")["compiler_dependency"] == dependency,
                    "actual serial cold compiler dependency differs")
            members.append({"id": number, "manifest_sha256": pin(raw)["sha256"],
                            "source_sha256": pin(source)["sha256"], "image_sha256": pin(image)["sha256"],
                            "image_bytes": len(image)})
        folder = root / "serial-build/modules-build/current-authority-entropy-fixture"
        original = document(folder / "manifest.json")
        raw = read(folder / "current-fixture.manifest.json")
        require(json.loads(raw) == projection.project_manifest(original, "standard"),
                "actual serial synthetic fixture inverse differs")
        image, source = read(folder / "module.image.bin"), read(folder / original["source"])
        require(pin(image) == FIXTURE and pin(source) == phase["fixture"]["source"],
                "actual serial entropy fixture changed")
        custody.compile_receipt(root, folder.relative_to(root), "module", compiler, source, "module.image.bin", "flat-x86-64")
        members[7] = {"id": 7, "manifest_sha256": pin(raw)["sha256"], "source_sha256": pin(source)["sha256"],
                      "image_sha256": pin(image)["sha256"], "image_bytes": len(image)}
        loaded = {"schema": "hepta.runtime.owner-export.loaded-fixture.v2", "profile_sha256": PROFILE_SHA,
                  "graph_manifest_sha256": pin(read(root / "serial-build/candidate-graph.json"))["sha256"],
                  "fixture_entropy": True, "members": members}
        require(loaded == phase["results"]["native"]["loaded"], "actual serial loaded inventory differs")
        return loaded

    def build_evidence(root, source):
        metadata = document(root / "native-build.json")
        require(metadata["schema"] == "hepta.runtime.current-authority-native-build-index.v1",
                "current physical build index differs")
        graph = root / common.safe_relative(metadata["manifest"])
        artifact = q.composition_artifacts(root / "cache-source", root / "build", graph, COMPILER["sha256"])
        cache_report = reports(root)["cache"]
        require(pin(read(graph)) == cache_report["manifest"]
                and artifact["executable_sha256"] == cache_report["executable"]["sha256"],
                "actual cache/packing artifact association differs")
        expected_modules = {row[1]: "build/modules/composition-" + pin(read(root / "cache-source" / row[1]))["sha256"][:24] + "/manifest.json"
                            for row in q.SPECS}
        expected_modules["native/caller_owner_export_packer.hepta"] = "build/modules/composition-" + PACKER_SHA[:24] + "/manifest.json"
        require(metadata["modules"] == expected_modules,
                "derived physical module index differs from all actual compiled members")
        scope_path = root / "scope-fixture/manifest.json"
        require(pin(read(scope_path)) == cache_report["scope_fixture"],
                "actual synthetic scope manifest changed")
        scope = document(scope_path)
        compiler, dependency = current_context(root)
        for name, source_name in (
                ("current-cache-entropy-fixture", "tests/hia_native/scope_entropy_fixture.hepta"),
                ("current-cache-scope-hex-fixture", "tests/hia_native/scope_hex_transport.hepta")):
            folder = root / "build/modules" / name
            image = read(folder / "module.image.bin")
            raw = read(root / "cache-source" / source_name)
            original_pin = cache_report["original_inputs"]["files"][RET + "/" + source_name]
            require(pin(raw) == {k: original_pin[k] for k in ("bytes", "sha256")},
                    "complete original cache fixture source changed")
            compiled(root / "cache-source", root / "build", source_name, name, raw, image,
                     compiler, dependency, artifact["artifact_sha256"])
        require(len(scope["members"]) == 8 and scope["qualification_fixture"] is True
                and scope["synthetic_entropy"] is True and scope["standalone_scope_executable_claimed"] is False,
                "actual synthetic scope domain differs")
        for number, row in enumerate(scope["members"]):
            original = (root / "build/modules/current-cache-scope-hex-fixture/manifest.json" if number == 0 else
                        root / "build/modules/current-cache-entropy-fixture/manifest.json" if number == 7 else
                        graph.parent / ("module_%02d.json" % number))
            metadata = document(original)
            stem = "module_%02d" % number
            copied = {**metadata, "source": stem + ".hepta", "image": stem + ".image.bin"}
            raw = read(scope_path.parent / (stem + ".json"))
            require(json.loads(raw) == copied and row == {"manifest": stem + ".json",
                    "manifest_sha256": pin(raw)["sha256"], "source_sha256": metadata["source_sha256"],
                    "image_sha256": metadata["image_sha256"]}
                    and read(scope_path.parent / copied["source"]) == read(original.parent / metadata["source"])
                    and read(scope_path.parent / copied["image"]) == read(original.parent / metadata["image"]),
                    "actual complete synthetic scope member differs")
        return {"image_sha256": artifact["image_sha256"], "source_sha256": artifact["source_sha256"],
                "executable_sha256": artifact["executable_sha256"],
                "executable_bytes": cache_report["executable"]["bytes"],
                "manifest_sha256": artifact["manifest_sha256"], "modules": artifact["artifact_sha256"],
                "loaded_fixture": serial_modules(root), "current_cold_admission": ADMISSION,
                "actual_current_composition": artifact}
    reader.build_evidence = build_evidence
    serial_reader = reader.read_capture

    # The complete already-qualified clear reader is reopened from its actual
    # source view. Only its two import names change to avoid colliding with the
    # independently retained serial reader's module names in this process.
    clear_root = capture / "clear/capture"
    clear_source = capture / "clear/source"
    clear_phase = reports(capture)["clear"]
    clear_raw = read(clear_source / "read_pairs.py")
    require(pin(clear_raw) == clear_phase["source_relations"]["reader"]["current"],
            "complete actual current clear reader changed")
    support.module("_current_clear_cases", clear_source / "original/cases.py",
                   read(clear_source / "original/cases.py"))
    support.module("_current_clear_retained_pairs", clear_source / "original/retained_pairs.py",
                   read(clear_source / "original/retained_pairs.py"))
    clear_derived, clear_alias_relation = clear.derive(clear_raw, [
        ("import cases\n", "import _current_clear_cases as cases\n"),
        ("from retained_pairs import pin\n", "from _current_clear_retained_pairs import pin\n")])
    clear_reader = support.module("_current_clear_pair_reader", clear_source / "read_pairs.py", clear_derived)
    clear_reader.CURRENT_BEFORE_IMAGE = clear_phase["build"]["images"]["before-owner"]["pin"]

    def clear_admission(root, source):
        readonly_raw = read(root.parent / "READONLY.json")
        phase = reports(root.parent.parent)["clear"]
        require(pin(readonly_raw) == phase["readonly_report"], "actual original clear read-only receipt changed")
        readonly = json.loads(readonly_raw)
        require(readonly["before"] == readonly["after"] and len(readonly["probes"]) == 11
                and readonly["native_or_rust_executions"] == 0
                and readonly["evidence"] == phase["paired_read"],
                "complete original clear read-only observation differs")
        for number, directory in enumerate((root, source)):
            expected = {key.split(":", 1)[1]: {"bytes": row["bytes"], "sha256": row["sha256"],
                        "mode": stat.S_IMODE(row["mode"])}
                        for key, row in readonly["before"].items()
                        if key.startswith(str(number) + ":") and row["sha256"] is not None}
            require(common.tree_files(directory) == expected,
                    "relocated complete clear source/capture differs from actual guarded bytes")
        build = document(root / "BUILD.json")
        require(build == phase["build"] and build["compiler"] == COMPILER
                and build["fresh_leaf_compiles"] == 4 and build["retained_owner_images"] == 0,
                "actual clear complete current compile domain differs")
        require(document(root.parent / "reader-controls/REPORT.json") == phase["controls"],
                "actual clear physical refusal report differs")
        for row in phase["controls"]["cases"]:
            folder = root.parent / "reader-controls" / row["case"]
            require(document(folder / "CONTROL.json") == row
                    and pin(read(folder / "GUARD.json")) == row["guard"]
                    and pin(read(folder / "capture" / row["changed_path"])) == row["changed_complete_file"],
                    "actual complete clear mutation/refusal evidence differs")
        return build
    clear_reader.current_source_admission = clear_admission

    def probe_evidence(root):
        phase = reports(root)["os"]["actual_probe"]
        compiler, dependency = current_context(root)
        images = {}
        for kind, name, source_name in (
                ("policy", "current-authority-loader-probe-policy", "native/authority_loader.hepta"),
                ("packer", "current-authority-candidate-packer", "tests/hia_native/authority_loader_probe_packer.hepta")):
            folder = root / "os-build/modules-build" / name
            original = document(folder / "manifest.json")
            manifest_name = "current-public.manifest.json" if kind == "policy" else "current-packer.manifest.json"
            projected = read(folder / manifest_name)
            require(json.loads(projected) == projection.project_manifest(original, "standard"),
                    "actual current probe manifest complete inverse differs")
            source, image = read(folder / original["source"]), read(folder / original["image"])
            require(source == read(root / "os-source" / source_name)
                    and pin(image) == phase[kind]["image"]
                    and document(folder / "build.json")["compiler_dependency"] == dependency,
                    "actual current probe source/image/dependency changed")
            custody.compile_receipt(root, folder.relative_to(root), "module", compiler, source, "module.image.bin", "flat-x86-64")
            images[kind] = image
        folder = root / "os/loader-probe"
        manifest = document(folder / "manifest.json")
        executable = read(folder / "authority-loader-probe.elf")
        frame = b"HIALODP1" + struct.pack("<Q", len(images["policy"])) + images["policy"]
        require(pin(executable) == phase["executable"] and read(folder / "pack.input.bin") == frame
                and manifest["pack_receipt"] == phase["native_pack_receipt"]
                and manifest["inspection"] == phase["inspection"] == entropy.inspect_elf(executable),
                "actual current probe packing/layout differs")
        require(manifest["compiler_commit"] == HEPTA["commit"]
                and manifest["compiler_sha256"] == COMPILER["sha256"]
                and manifest["policy_image_sha256"] == pin(images["policy"])["sha256"]
                and manifest["packer_image_sha256"] == pin(images["packer"])["sha256"]
                and manifest["production_activated"] is False
                and manifest["qualification_fixture"] is True,
                "actual probe source/compiler/scope differs")
        entropy.native_receipt(manifest["pack_receipt"], image=images["packer"], source=frame,
                               output=read(folder / "pack.output.bin"), produced=executable)
        require(document(folder / "pack.receipt.json") == manifest["pack_receipt"],
                "actual complete probe pack receipt changed")
        return {"status": "PASS", "complete_current_compile_products": 2,
                "executable": pin(executable), "inspection": phase["inspection"]}

    def read_capture(root, source_root, pins_sha):
        for name, expected in profile["files"].items():
            require(pin(read(Path(root) / "reader-sources" / name))
                    == {k: expected[k] for k in ("bytes", "sha256")},
                    "complete original reader source changed during read")
        result = serial_reader(root, source_root, pins_sha)
        root = Path(root).absolute()
        controller = q.controller_evidence(root / "controller-source", root / "controller")
        scope = document(root / "scope-fixture/manifest.json")
        graph = document(root / document(root / "native-build.json")["manifest"])
        q.direct_loaded_evidence(root / "controller-source", controller["loaded_artifacts"], authority=graph,
                                 scope=scope, scope_sha256=pin(read(root / "scope-fixture/manifest.json"))["sha256"])
        actual_os = reports(root)["os"]
        kernel = q.kernel_evidence(root / "os-source", root / "os/kernel",
                                    actual_os["actual_probe"]["executable"]["sha256"])
        transport = q.transport_evidence(root / "os-source", root / "os/transport",
                                          result["build"]["executable_sha256"], root / "controller")
        packer = q.packer_evidence(root / "cache-source", root / "packer.json", result["build"]["actual_current_composition"])
        probe = probe_evidence(root)
        clear_result = clear_reader.read(root / "clear/capture", root / "clear/source")
        require(clear_result == reports(root)["clear"]["paired_read"], "complete original current clear result differs")
        result.update(controller=controller, loader_kernel=kernel, transport=transport, packer=packer,
                      loader_probe=probe, current_clear=clear_result,
                      actual_independent_qualification_reports=REPORTS,
                      reader_original_semantic_functions=list(unchanged),
                      current_rust_middleware_qualified=False,
                      native_or_rust_executions=0, reader_writes=0)
        return result

    reader.read_capture = read_capture
    controls = module("controls", REF + "/" + CASE + "/controls.py")
    guard = module("_current_original_readonly_guard", REF + "/" + CASE + "/verify_readonly.py")
    source_evidence(capture / "source", source_sha)
    relations = {"serial_reader": reader_relation, "qualification": qrelation,
                 "entropy_reader": entropy_relation, "clear_import_aliases": clear_alias_relation,
                 "complete_unchanged_semantic_functions": list(unchanged),
                 "actual_fork_process_adapter": True, "historical_bootstrap_receipt_claimed": False,
                 "historical_native_build_process_claimed": False}
    return read_capture, controls, guard, relations


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--controls", type=Path)
    parser.add_argument("--foreign-path", type=Path)
    parser.add_argument("--qualification-output", type=Path)
    args = parser.parse_args()
    reader, controls, guard, relations = load(args.capture, args.source_sha256)
    if args.qualification_output is not None:
        original = read(args.capture / "reader-sources" / REF / CASE / "qualify.py")
        namespace = {name: getattr(sys.modules["common"], name)
                     for name in ("document", "require", "read", "sha", "encoded")}
        namespace["read_capture"] = reader
        node = original_ast(original, "qualification")
        exec(compile(ast.Module(body=[node], type_ignores=[]), "complete-original-qualification", "exec"), namespace)
        result = guard.guarded(lambda: namespace["qualification"](args.qualification_output, args.source_sha256),
                               roots=[args.qualification_output], foreign_path=args.foreign_path)
        sys.stdout.buffer.write(encode({"complete_original_final_qualification": result,
            "original_function_source": pin(ast.get_source_segment(original.decode(), node).encode()),
            "source_relations": relations}))
    elif args.controls is not None:
        controls.run(args.capture, args.controls, args.source_sha256)
    elif args.foreign_path is not None:
        result = guard.guarded(lambda: reader(args.capture, args.capture / "source", args.source_sha256),
                               roots=[args.capture], foreign_path=args.foreign_path)
        sys.stdout.buffer.write(encode(result))
    else:
        sys.stdout.buffer.write(encode({"evidence": reader(args.capture, args.capture / "source", args.source_sha256),
                                       "source_relations": relations}))
