# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read complete current packing provenance and the original full-buffer guards.

This reader accepts an already admitted current compiler. It never compiles,
maps, or invokes a target. Each independent previous producer is read through
the complete original B3/G3 reader; summaries do not substitute for native
inputs, full outputs, explicit source lowering, or immutable producer files.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import struct
import types

REFERENCE = "tests/hia_native/public_authority_ci/owner-reference"
RETAINED = "tests/hia_native/public_authority_ci/authority-retained"
READER = REFERENCE + "/tests/hia_native/caller_owner_export/reader.py"
DERIVER = "authoring/current_authority/qualify_packing.py"
PROFILE = "native/caller_owner_export_profile.json"
PACKER = REFERENCE + "/native/caller_owner_export_packer.hepta"
OLD_PROFILE = REFERENCE + "/" + PROFILE
PINS = {
    READER: {"bytes": 32033, "sha256": "4e63297590ed184b3a9a440a80fcd073307ce6ba313dc39664c628151c533025"},
    DERIVER: {"bytes": 19751, "sha256": "4d1e28db30710c881b374c97bf129e0d90db1eaee54b22aca175b1bc8ced2400"},
    REFERENCE + "/scripts/hia_native_authority_layout.py": {"bytes": 6896, "sha256": "3a26e29ea83cc45786335c41fe7c3fd1f91619effe21f4216309d0d27a9d00b8"},
    RETAINED + "/scripts/hia_native_entropy_qualification.py": {"bytes": 24405, "sha256": "4eed770027867bfa983cab9d46f015cf576004eedd28a561d88062db9fe3f590"},
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def complete_functions(raw, names, namespace, filename):
    nodes = [node for node in ast.parse(raw).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    require(len(nodes) == len(names) and {node.name for node in nodes} == set(names),
            "complete original function inventory differs")
    tree = ast.Module(body=copy.deepcopy(nodes), type_ignores=[])
    ast.fix_missing_locations(tree)
    exec(compile(tree, filename, "exec", dont_inherit=True), namespace)
    return {node.name: pin(ast.get_source_segment(raw.decode(), node).encode()) for node in nodes}


def original_pack_buffer_program(raw):
    """Extract every original statement from pack/call to the count guard.

    The six complete statements, including all three original refusal bodies,
    retain their original AST. Only their previously admitted local inputs are
    supplied by the current independent producer reader.
    """
    require(pin(raw) == PINS[READER], "complete original semantic reader changed")
    functions = [node for node in ast.parse(raw).body
                 if isinstance(node, ast.FunctionDef) and node.name == "build_evidence"]
    require(len(functions) == 1, "original packing semantic function differs")
    nodes = functions[0].body
    starts = [index for index, node in enumerate(nodes)
              if isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "pack"]
    require(len(starts) == 1, "one original complete packing buffer block required")
    selected = copy.deepcopy(nodes[starts[0]:starts[0] + 6])
    require(len(selected) == 6 and all(isinstance(node, ast.Assign) for node in selected[:3])
            and [node.targets[0].id for node in selected[:3]] == ["pack", "out", "workspace"]
            and all(isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, ast.Name) and node.value.func.id == "require"
                    for node in selected[3:]), "complete original packing predicate structure differs")
    wrapper = ast.parse("def check_original_pack():\n    pass\n").body[0]
    wrapper.body = selected
    tree = ast.Module(body=[wrapper], type_ignores=[])
    ast.fix_missing_locations(tree)
    return tree, {"original_reader": pin(raw), "complete_original_statements": 6,
        "complete_original_refusals": 3,
        "original_statement_asts": [ast.dump(node, include_attributes=False) for node in selected],
        "original_full_input_output_workspace_and_pid_count_guards_exact": True}


def check_original_pack_buffers(reader_raw, *, read, document, folder, frame,
                                executable, layout, process_pid, packer_manifest_sha256):
    tree, proof = original_pack_buffer_program(reader_raw)
    namespace = {"read": read, "document": document, "require": require,
        "sha": lambda raw: pin(raw)["sha256"], "capture": Path(folder),
        "frame": frame, "executable": executable, "layout": layout,
        "outer": {"pid": process_pid},
        "loaded": {"native/caller_owner_export_packer.hepta": {
            "manifest_sha256": packer_manifest_sha256}}}
    exec(compile(tree, "<complete-original-pack-buffer-guards>", "exec", dont_inherit=True), namespace)
    namespace["check_original_pack"]()
    return proof


ORIGIN_DRIVER_PIN = {'bytes': 8576, 'sha256': '78bf9f08adb6109c40cc00e4048ad6e0fe2c2cbdbb5b9582646efec0dce3d3a7'}


def admit_captured_packing_invocation(argv, driver, qualifier, read, driver_root,
                                     folder, author, runtime_source, compiler_source):
    """Bind the new explicit origin driver to the actual literal child program.

    This validates an already recorded invocation. It executes no program and
    accepts no substitute for the subsequent complete producer/buffer readers.
    """
    require(type(argv) is list and all(type(value) is str for value in argv)
            and len(argv) >= 7 and argv[1:4] == ["-I", "-B", "-c"],
            "complete captured packing argument vector required")
    require(type(driver) is dict and driver.get("driver_source") == ORIGIN_DRIVER_PIN
            and pin(read(Path(driver_root) / "DRIVER_SOURCE.py")) == ORIGIN_DRIVER_PIN,
            "complete explicit-origin packing driver differs")
    captured = driver.get("actual_captured_qualifier")
    require(type(captured) is dict and set(captured) == {"path", "bytes", "sha256"}
            and type(captured["path"]) is str and Path(captured["path"]).is_absolute()
            and Path(captured["path"]).as_posix() == captured["path"]
            and ".." not in Path(captured["path"]).parts
            and captured["path"].endswith("/hia/authoring/current_authority_g3/run_authority.py")
            and {key: captured[key] for key in ("bytes", "sha256")} == pin(qualifier)
            and read(Path(driver_root) / "CAPTURED_QUALIFIER.py") == qualifier,
            "actual captured complete packing qualifier differs")
    bootstrap = ('import sys\np=' + repr(captured["path"]) + '\nr=' + repr(qualifier)
        + '\nsys.argv=[p,*sys.argv[1:]]\ng={"__name__":"__main__","__file__":p,"__package__":None,"__spec__":None}\n'
        + 'exec(compile(r,p,"exec",dont_inherit=True),g)\n')
    require(argv[1:5] == ["-I", "-B", "-c", bootstrap]
            and argv[5:7] == ["--role", "packing"],
            "actual child did not execute the complete captured packing bytes")
    selected = {"--role": "packing", "--output": str(folder), "--producer-commit": author,
        "--expected-runtime-commit": runtime_source["commit"],
        "--expected-runtime-tree": runtime_source["tree"],
        "--expected-hepta-commit": compiler_source["commit"],
        "--expected-hepta-tree": compiler_source["tree"]}
    for name, expected in selected.items():
        require(argv.count(name) == 1 and argv.index(name) + 1 < len(argv)
                and argv[argv.index(name) + 1] == expected,
                "captured packing invocation changed its selected source/output: " + name)
    return {"mode": "captured-complete-qualifier", "driver": ORIGIN_DRIVER_PIN,
        "qualifier": pin(qualifier), "captured_qualifier_execution": True,
        "process_budget_checks_remain_in_original_constructor": True,
        "native_execution_inferred_from_source": False}


class PackingEvidence:
    """Complete readback of one actual current authority packing result."""
    def __init__(self, owner, folder, report_sha256, driver_report, driver_report_sha256,
                 expected_author, current_api):
        require(type(owner) is current_api.CurrentPublicCompiler and owner._v2 is True,
                "an actual current public compiler is required")
        owner._recheck()
        self.owner, self.api = owner, current_api
        self.files, self.stamps = {}, {}
        self.folder = Path(folder).absolute()
        require(self.folder.resolve(strict=True) == self.folder and self.folder.is_dir(),
                "canonical actual packing output required")
        self.report_raw = self.read(self.folder / "QUALIFICATION.json")
        require(pin(self.report_raw)["sha256"] == report_sha256,
                "selected complete packing report changed")
        report = self.document(self.folder / "QUALIFICATION.json")
        require(report["schema"] == "hepta.runtime.current-authority-packing-candidate.v2"
                and report["status"] == "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS"
                and report["runtime_source"] == owner.runtime_tuple
                and report["source_binding"] == pin(owner.binding_raw)
                and report["qualification_author"]["commit"] == expected_author
                and report["complete_initial_pack_buffers_retained"] is True
                and report["scope"]["production_activated"] is False
                and report["scope"]["public_route_qualified"] is False,
                "actual current packing source, completion, or scope differs")
        driver_raw = self.read(driver_report)
        require(pin(driver_raw)["sha256"] == driver_report_sha256,
                "actual packing orchestration record changed")
        driver = json.loads(driver_raw, object_pairs_hook=current_api.unique)
        require(driver["schema"] == "hia-current-authority-native-driver.v2"
                and driver["status"] == "PASS"
                and driver["runtime_commit"] == owner.runtime_tuple["commit"]
                and driver["runtime_tree"] == owner.runtime_tuple["tree"]
                and driver["hepta_commit"] == owner.expected_hepta["commit"]
                and driver["hepta_tree"] == owner.expected_hepta["tree"]
                and driver["author_commit"] == expected_author,
                "complete actual packing driver belongs to another tuple")
        commands = [row for row in driver["commands"] if row["label"] == "actual-packing"]
        require(len(commands) == 1, "one actual packing producer process required")
        process = commands[0]
        require(process["started"] is True and process["timed_out"] is False
                and process["returncode"] == 0 and process["timeout_seconds"] == 4800
                and type(process["pid"]) is int and process["pid"] == process["pgid"] > 1
                and type(process["parent_pid"]) is int and process["parent_pid"] > 1
                and 0 < process["elapsed_seconds"] <= 4801,
                "actual packing process failed or lost its original budget")
        argv = process["command"]
        if type(argv) is list and len(argv) > 3 and argv[3] == "-c":
            self.invocation_proof = admit_captured_packing_invocation(
                argv, driver, self.bound("authoring/current_authority_g3/run_authority.py"),
                self.read, Path(driver_report).parent, self.folder, expected_author,
                owner.runtime_tuple, owner.expected_hepta)
        else:
            require(type(argv) is list and argv[1:3] == ["-I", "-B"]
                    and argv[3].endswith("/hia/authoring/current_authority_g3/run_authority.py")
                    and argv[4:6] == ["--role", "packing"]
                    and argv[argv.index("--output") + 1] == str(self.folder)
                    and argv[argv.index("--producer-commit") + 1] == expected_author,
                    "actual packing command selected another source or output")
            self.invocation_proof = {"captured_qualifier_execution": False,
                                     "mode": "retained-pathname-invocation"}
        for stream in ("stdout", "stderr"):
            row = process[stream]
            require(type(row["path"]) is str and Path(row["path"]).name == row["path"],
                    "actual packing process stream escaped")
            raw = self.read(Path(driver_report).parent / row["path"])
            require(pin(raw) == {key: row[key] for key in ("bytes", "sha256")},
                    "complete actual packing process stream changed")
        self.process = process
        self.report = report
        pair_source = self.bound("scripts/public_current_paired_audit.py")
        paired = types.ModuleType("_captured_current_authority_pair")
        paired.__file__ = str(owner.runtime / "scripts/public_current_paired_audit.py")
        exec(compile(pair_source, paired.__file__, "exec", dont_inherit=True), paired.__dict__)
        profile_raw = owner._core.profile_raw
        descriptor = report["compiler_custody"]
        helper = types.SimpleNamespace(require=require, identity=pin, unique=current_api.unique)
        custody_raw = self.read(descriptor["record"])
        custody = json.loads(custody_raw, object_pairs_hook=current_api.unique)
        self.pair = paired.CompilerPair(owner,
            {"compiler_custody": descriptor, "compiler_dependency": report["compiler"]},
            json.loads(profile_raw, object_pairs_hook=current_api.unique), profile_raw,
            Path(descriptor["record"]).parent, Path(custody["cold_compiler"]["report"]["path"]), helper)
        self.profile_raw = self.read(self.folder / "candidate-profile.json")
        self.profile = self.document(self.folder / "candidate-profile.json")
        self.provenance = self.document(self.folder / "candidate-provenance.json")
        original = json.loads(self.bound(PROFILE), object_pairs_hook=current_api.unique)
        restored = copy.deepcopy(self.profile)
        require(len(restored["members"]) == len(original["members"]) == 9,
                "complete ordered packing capability domain differs")
        for prior, row in zip(original["members"], restored["members"], strict=True):
            row.update(image_bytes=prior["image_bytes"], image_sha256=prior["image_sha256"])
        for key in ("compiler_custody", "compiler_custody_sha256", "compiler_mode"):
            del restored[key]
        restored.update(compiler_commit=original["compiler_commit"], compiler_sha256=original["compiler_sha256"])
        require(restored == original and self.profile["compiler_custody"] == descriptor
                and self.profile["compiler_custody_sha256"] == descriptor["pin"]["sha256"]
                and self.profile["compiler_mode"] == current_api.CURRENT_MODE,
                "whole original packing capability inverse differs")
        graph_raw = self.read(self.folder / "candidate-graph.json")
        graph = json.loads(graph_raw, object_pairs_hook=current_api.unique)
        require(len(graph["members"]) == 9 and graph["profile"] == self.profile["members"]
                and graph["candidate_only"] is True and graph["executable"] == "native-authority.elf",
                "actual complete packing graph differs")
        records = report["members"]
        require(type(records) is dict and len(records) == 10,
                "exact nine public images plus one real packer required")
        self.members, images, used = [], [], set()
        for index, (row, copied) in enumerate(zip(self.profile["members"], graph["members"], strict=True)):
            require(row["id"] == index and type(copied["manifest"]) is str
                    and not Path(copied["manifest"]).is_absolute()
                    and ".." not in Path(copied["manifest"]).parts,
                    "actual graph member ordering or path differs")
            path = self.folder / copied["manifest"]
            require(str(path) in records and str(path) not in used, "unregistered packed member")
            used.add(str(path))
            record = records[str(path)]
            source = self.bound(row["source"])
            admitted = self.member(path, record, source)
            require(pin(admitted["manifest"])["sha256"] == copied["manifest_sha256"]
                    and pin(source)["sha256"] == row["source_sha256"]
                    and pin(admitted["image"]) == {"bytes": row["image_bytes"], "sha256": row["image_sha256"]},
                    "complete embedded image or copied manifest differs")
            self.members.append(admitted)
            images.append(admitted["image"])
        deriver_raw = self.bound(DERIVER)
        namespace = {"copy": copy, "struct": struct, "require": require, "pin": pin}
        function_pins = complete_functions(deriver_raw, ("derive_packer",), namespace, str(owner.runtime / DERIVER))
        derived, relation = namespace["derive_packer"](self.bound(PACKER),
            json.loads(self.bound(OLD_PROFILE), object_pairs_hook=current_api.unique), self.profile)
        expected_relation = {**relation, "kind": "complete-original-153-context-packer",
            "current_profile": pin(encoded(self.profile)), "original_profile": pin(self.bound(OLD_PROFILE)),
            "original_deriver": {"path": str(owner.runtime / DERIVER), **pin(deriver_raw)},
            "complete_deriver_function": function_pins["derive_packer"],
            "actual_nine_registered_images": [records[str(self.folder / row["manifest"])] for row in graph["members"]]}
        require(report["source_relation"] == expected_relation
                and self.document(self.folder / "PACKER_SOURCE_RELATION.json") == expected_relation
                and self.read(self.folder / "source-registry/current_authority_packer.hepta") == derived,
                "complete original 153-context packer derivation differs")
        original_provenance = json.loads(self.bound(REFERENCE + "/native/caller_owner_export_packer_provenance.json"),
                                         object_pairs_hook=current_api.unique)
        expected_provenance = {**original_provenance,
            "profile_sha256": pin(encoded(self.profile))["sha256"],
            "source_sha256": pin(derived)["sha256"],
            "current_candidate_rebind": {"relation": pin(encoded(expected_relation)),
                "profile": pin(encoded(self.profile)), "qualification_author": expected_author,
                "candidate_only": True}}
        require(self.provenance == expected_provenance,
                "complete original static ELF adapter provenance differs")
        self.packer_source = derived
        self.packer_source_path = self.folder / "source-registry/current_authority_packer.hepta"
        packer_record = report["packer"]
        path = Path(packer_record["public_manifest"]["path"])
        require(str(path) in records and set(records) - used == {str(path)}
                and packer_record["source_relation"] == expected_relation
                and self.document(self.folder / "source-registry/current-authority-candidate-packer.json") == packer_record,
                "actual separately compiled native packer relation differs")
        self.packer = self.member(path, records[str(path)], derived)
        require(packer_record["source"] == pin(derived)
                and packer_record["image"] == pin(self.packer["image"])
                and packer_record["public_manifest"] == records[str(path)]["public_manifest"],
                "actual packer source, image, or public projection differs")
        frame_namespace = {"hashlib": hashlib, "struct": struct}
        frame_source = self.bound(REFERENCE + "/scripts/hia_native_owner_export_build.py")
        frame_pins = complete_functions(frame_source, ("sha", "require", "make_frame"),
                                       frame_namespace, "<complete-original-frame-builder>")
        self.frame = frame_namespace["make_frame"](self.profile, images)
        require(pin(self.frame) == report["frame"] and frame_pins == report["frame_original_functions"],
                "complete original packing frame relation differs")
        self.executable = self.read(self.folder / "native-authority.elf")
        require(pin(self.executable) == report["executable"]
                and graph["executable_sha256"] == pin(self.executable)["sha256"],
                "actual complete packed executable changed")
        layout_name = REFERENCE + "/scripts/hia_native_authority_layout.py"
        layout_module = types.ModuleType("_captured_authority_layout")
        layout_module.__file__ = str(owner.runtime / layout_name)
        exec(compile(self.bound(layout_name), layout_module.__file__, "exec", dont_inherit=True), layout_module.__dict__)
        layout = layout_module.validate_authority_layout(self.executable, self.frame, self.profile, self.provenance)
        require(layout == report["exact_original_layout"], "complete original ELF layout differs")
        elf_namespace = {"hashlib": hashlib, "struct": struct}
        self.elf_function_sources = complete_functions(
            self.bound(RETAINED + "/scripts/hia_native_entropy_qualification.py"),
            ("digest", "inspect_elf"), elf_namespace, "<complete-original-ELF-inspector>")
        self.elf_inspection = elf_namespace["inspect_elf"](self.executable)
        self.buffer_proof = check_original_pack_buffers(self.bound(READER), read=self.read,
            document=self.document, folder=self.folder, frame=self.frame, executable=self.executable,
            layout=layout, process_pid=process["pid"],
            packer_manifest_sha256=pin(self.packer["manifest"])["sha256"])
        require(self.document(self.folder / "pack/call.json") == report["initial_pack_call"],
                "actual full initial native pack observation changed")
        self.recheck()

    def read(self, path):
        path = Path(path).absolute()
        info = path.lstat()
        stamp = tuple(getattr(info, key) for key in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
        raw = self.api.read(path)
        after = path.lstat()
        require(stamp == tuple(getattr(after, key) for key in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
                and (path not in self.files or (self.files[path] == raw and self.stamps[path] == stamp)),
                "physical packing evidence changed")
        self.files[path], self.stamps[path] = raw, stamp
        return raw

    def document(self, path):
        return json.loads(self.read(path), object_pairs_hook=self.api.unique)

    def bound(self, name):
        require(type(name) is str and name and not Path(name).is_absolute() and ".." not in Path(name).parts,
                "canonical bound source path required")
        raw = self.read(self.owner.runtime / name)
        require(self.owner.binding["sources"].get(name) == pin(raw)
                and (name not in PINS or PINS[name] == pin(raw)), "bound complete original source differs")
        return raw

    def member(self, path, record, source):
        require(path.is_relative_to(self.folder) and record["schema"] == "hepta.runtime.current-public-member.v2"
                and record["runtime_source"] == self.owner.runtime_tuple
                and record["compiler_dependency"] == self.report["compiler"]
                and record["buffer_profile"] == "standard"
                and record["complete_original_producer_directory_preserved"] is True,
                "actual compiled member source tuple or profile differs")
        raw = self.read(path)
        require(record["public_manifest"] == {"path": str(path), **pin(raw)},
                "actual public manifest record differs")
        metadata = self.document(path)
        original_path = Path(record["original_native_manifest"]["path"])
        require(original_path.is_relative_to(self.folder), "original producer escaped its actual capture")
        original_raw = self.read(original_path)
        original = self.document(original_path)
        require(record["original_native_manifest"] == {"path": str(original_path), **pin(original_raw)}
                and metadata == self.api.project_manifest(original, "standard"),
                "complete original public projection differs")
        for item in (metadata, original):
            for key in ("source", "image"):
                require(type(item[key]) is str and Path(item[key]).name == item[key]
                        and item[key] not in ("", ".", ".."), "native member path escaped")
        image = self.read(path.parent / metadata["image"])
        require(self.read(path.parent / metadata["source"]) == source
                and self.read(original_path.parent / original["source"]) == source
                and self.read(original_path.parent / original["image"]) == image
                and record["source"] == pin(source) and record["image"] == pin(image)
                and metadata["source_sha256"] == pin(source)["sha256"]
                and metadata["image_sha256"] == pin(image)["sha256"]
                and record["original_build_receipt_path"] == str(original_path.parent / "build.json")
                and record["original_build_receipt"] == pin(self.read(original_path.parent / "build.json"))
                and self.document(path.parent / "CURRENT_PUBLIC_MEMBER.json") == record,
                "actual original source, image, receipt, or copied metadata differs")
        producer = self.pair.admit_inner(original, image)
        return {"manifest_path": path, "manifest": raw, "metadata": metadata,
                "source": source, "image": image, "producer_readback": producer}

    def recheck(self):
        self.pair.recheck()
        for path in tuple(self.files):
            self.read(path)
        self.owner._recheck()

