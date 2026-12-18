# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read one actual current serial run and its complete original observations.

The nine original capabilities and the independent entropy fixture are admitted
from their full producers. The original 493-call reader is executed unchanged;
legacy observations are not misrepresented as retained borrowed-buffer traces.
This module neither compiles nor maps nor invokes a target.
"""
from __future__ import annotations

import ast
import copy
import gzip
import hashlib
import json
from pathlib import Path
import stat
import struct
import types

REFERENCE = "tests/hia_native/public_authority_ci/owner-reference"
CASE = "tests/hia_native/caller_owner_export"
PROFILE = "native/caller_owner_export_profile.json"
FIXTURE = REFERENCE + "/tests/hia_native/scope_entropy_fixture.hepta"
ORIGINAL = "authoring/current_authority"
DRIVER = "authoring/current_authority_g3/run_authority.py"
READER = REFERENCE + "/" + CASE + "/reader.py"
DRIVER_PIN = {"bytes": 8600, "sha256": "6f04821e580c6a220a105798f24d59d0a23d493171aeda05b0428ddc0fe65040"}
NEW_ORIGIN_DRIVER_PIN = {'bytes': 8606, 'sha256': 'ccfe4eead763abb601ab25912c013cfc1f3a45e46bce368fbd9941fa9eca4ec1'}
READER_PIN = {"bytes": 32033, "sha256": "4e63297590ed184b3a9a440a80fcd073307ce6ba313dc39664c628151c533025"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def source_module(name, path, raw):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value


def fixture_loaded(profile_raw, graph_raw, members, fixture):
    """Reconstruct the actual nine loaded identities, never copy a summary."""
    require(type(members) is list and len(members) == 9, "exact nine complete serial members required")
    rows = [{"id": number, "manifest_sha256": pin(item["manifest"])["sha256"],
             "source_sha256": pin(item["source"])["sha256"],
             "image_sha256": pin(item["image"])["sha256"], "image_bytes": len(item["image"])}
            for number, item in enumerate(members)]
    rows[7] = {"id": 7, "manifest_sha256": pin(fixture["manifest"])["sha256"],
               "source_sha256": pin(fixture["source"])["sha256"],
               "image_sha256": pin(fixture["image"])["sha256"], "image_bytes": len(fixture["image"])}
    return {"schema": "hepta.runtime.owner-export.loaded-fixture.v2",
            "profile_sha256": pin(profile_raw)["sha256"],
            "graph_manifest_sha256": pin(graph_raw)["sha256"],
            "fixture_entropy": True, "members": rows}


def original_legacy_region(raw):
    """Retain every original legacy summary and source guard unchanged."""
    require(pin(raw) == READER_PIN, "complete original serial reader differs")
    function = [node for node in ast.parse(raw).body
                if isinstance(node, ast.FunctionDef) and node.name == "read_capture"]
    require(len(function) == 1, "one complete original capture reader required")
    def assignment(node, name):
        return isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name
    starts = [i for i, node in enumerate(function[0].body) if assignment(node, "legacy")]
    ends = [i for i, node in enumerate(function[0].body) if assignment(node, "kernel")]
    require(len(starts) == len(ends) == 1 and starts[0] < ends[0], "complete original legacy region differs")
    original = copy.deepcopy(function[0].body[starts[0]:ends[0]])
    wrapper = ast.parse("def check_legacy():\n    pass\n").body[0]
    wrapper.body = original
    tree = ast.Module(body=[wrapper], type_ignores=[])
    ast.fix_missing_locations(tree)
    return tree, {"complete_original_legacy_region_asts": [ast.dump(node, include_attributes=False) for node in original],
                  "complete_original_legacy_summary_and_source_guards_exact": True}


def original_legacy_projection(raw):
    """Retain the complete original observation-to-reference projection."""
    function = [node for node in ast.parse(raw).body
                if isinstance(node, ast.FunctionDef) and node.name == "run"]
    require(len(function) == 1, "one complete original legacy body required")
    body = function[0].body
    starts = [i for i, node in enumerate(body) if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == "expected" for target in node.targets)]
    require(len(starts) == 1, "one complete original legacy projection required")
    start = starts[0]
    ends = [i for i in range(start, len(body)) if isinstance(body[i], ast.Expr)
            and isinstance(body[i].value, ast.Call) and isinstance(body[i].value.func, ast.Attribute)
            and body[i].value.func.attr == "write_bytes"]
    require(ends and ends[0] > start, "complete original legacy projection boundary differs")
    selected = copy.deepcopy(body[start:ends[0]])
    tree = ast.Module(body=selected, type_ignores=[])
    ast.fix_missing_locations(tree)
    return tree, {"complete_original_reference_projection_asts": [ast.dump(node, include_attributes=False) for node in selected],
                  "whole_original_legacy_reference_projection_exact": True}


class SerialEvidence:
    def __init__(self, owner, folder, report_sha256, driver_report, driver_report_sha256,
                 expected_author, current_api, packing_reader):
        require(type(owner) is current_api.CurrentPublicCompiler and owner._v2 is True,
                "an actual current public compiler is required")
        owner._recheck()
        self.owner, self.api, self.packing = owner, current_api, packing_reader
        # Reuse the complete physical and per-product readers; their __init__ is
        # specifically for packing, so initialize their common evidence state.
        self.base = object.__new__(packing_reader.PackingEvidence)
        self.base.owner, self.base.api = owner, current_api
        self.base.files, self.base.stamps = {}, {}
        self.folder = self.base.folder = Path(folder).absolute()
        require(self.folder.resolve(strict=True) == self.folder and self.folder.is_dir(),
                "canonical actual serial evidence required")
        self.inventories = {}
        self.report_raw = self.read(self.folder / "QUALIFICATION.json")
        require(pin(self.report_raw)["sha256"] == report_sha256, "selected complete serial report changed")
        self.report = self.base.report = self.document(self.folder / "QUALIFICATION.json")
        report = self.report
        require(report["schema"] == "hepta.runtime.current-authority-serial-candidate.v2"
                and report["status"] == "ORIGINAL_SERIAL_BODIES_CURRENT_NATIVE_PASS"
                and report["runtime_source"] == owner.runtime_tuple
                and report["source_binding"] == pin(owner.binding_raw)
                and report["qualification_author"]["commit"] == expected_author
                and all(report[key] is True for key in ("original_native_and_legacy_test_bodies_unchanged",
                    "original_guard_nodes_unchanged", "original_replay_deadlines_unchanged")),
                "actual serial tuple, result, or original guards differ")
        self.driver_process = self.check_driver(Path(driver_report), driver_report_sha256, expected_author)
        pair_name = "scripts/public_current_paired_audit.py"
        paired = source_module("_serial_complete_paired_reader", owner.runtime / pair_name, self.bound(pair_name))
        descriptor = report["compiler_custody"]
        custody = self.document(descriptor["record"])
        helper = types.SimpleNamespace(require=require, identity=pin, unique=current_api.unique)
        self.pair = self.base.pair = paired.CompilerPair(owner,
            {"compiler_custody": descriptor, "compiler_dependency": report["compiler"]},
            json.loads(owner._core.profile_raw, object_pairs_hook=current_api.unique), owner._core.profile_raw,
            Path(descriptor["record"]).parent, Path(custody["cold_compiler"]["report"]["path"]), helper)
        self.check_original_inputs()
        self.check_graph()
        self.check_source_view()
        self.check_executed_qualifier()
        self.check_observations()
        self.recheck()

    def read(self, path):
        return self.base.read(path)

    def document(self, path):
        return self.base.document(path)

    def bound(self, name):
        return self.base.bound(name)

    def inventory(self, root):
        root = Path(root)
        require(root.resolve(strict=True) == root and root.is_dir(), "canonical serial evidence directory required")
        names = []
        for path in sorted(root.rglob("*")):
            mode = path.lstat().st_mode
            require(not path.is_symlink() and (stat.S_ISDIR(mode) or stat.S_ISREG(mode)),
                    "serial evidence directory contains an alias or special file")
            names.append((path.relative_to(root).as_posix(), stat.S_IFMT(mode)))
        snapshot = tuple(names)
        require(root not in self.inventories or self.inventories[root] == snapshot,
                "complete serial evidence directory membership changed")
        self.inventories[root] = snapshot
        return {name: pin(self.read(root / name)) for name, kind in snapshot if kind == stat.S_IFREG}

    def check_driver(self, path, digest, author):
        require(path.parent == self.folder.parent and path.name == "DRIVER_REPORT.json",
                "actual serial driver is outside its selected invocation")
        raw = self.read(path)
        require(pin(raw)["sha256"] == digest, "actual complete serial driver changed")
        driver = json.loads(raw, object_pairs_hook=self.api.unique)
        require(driver["schema"] == "hia-current-authority-serial-driver.v1" and driver["status"] == "PASS"
                and driver["runtime_commit"] == self.owner.runtime_tuple["commit"]
                and driver["runtime_tree"] == self.owner.runtime_tuple["tree"]
                and driver["hepta_commit"] == self.owner.expected_hepta["commit"]
                and driver["hepta_tree"] == self.owner.expected_hepta["tree"]
                and driver["author_commit"] == author and driver["actual_stages_selected"] == ["serial"]
                and driver["serial_replay_executed"] is True
                and driver["production_activated"] is False and driver["whole_public_runtime_qualified"] is False
                and driver["original_child_deadline_seconds"] == 60
                and driver["original_compiler_owner_budgets"] == {"wall": 20, "cpu": 10, "cleanup": 3},
                "actual serial orchestration tuple, selection, or budgets differ")
        require(pin(self.read(path.parent / "DRIVER_SOURCE.py")) == driver["driver_source"]
                and driver["driver_source"] in (DRIVER_PIN, NEW_ORIGIN_DRIVER_PIN),
                "complete actual serial orchestration source differs")
        qualifier = self.bound(DRIVER)
        captured = driver["actual_captured_qualifier"]
        require({key: captured[key] for key in ("bytes", "sha256")} == pin(qualifier)
                and self.read(path.parent / "CAPTURED_QUALIFIER.py") == qualifier,
                "actual executed captured serial qualifier differs")
        commands = [row for row in driver["commands"] if row["label"] == "actual-serial"]
        require(len(commands) == 1, "one actual serial orchestration child required")
        process = commands[0]
        require(process["started"] is True and process["timed_out"] is False
                and type(process["returncode"]) is int and process["returncode"] == 0
                and process["timeout_seconds"] == 4800 and 0 < process["elapsed_seconds"] <= 4801
                and type(process["pid"]) is int and process["pid"] == process["pgid"] > 1
                and process["parent_pid"] == driver["pid"], "actual serial producer failed or changed its budget")
        bootstrap = ('import sys\np=' + repr(captured["path"]) + '\nr=' + repr(qualifier)
            + '\nsys.argv=[p,*sys.argv[1:]]\ng={"__name__":"__main__","__file__":p,"__package__":None,"__spec__":None}\n'
            + 'exec(compile(r,p,"exec",dont_inherit=True),g)\n')
        command = process["command"]
        require(command[1:5] == ["-I", "-B", "-c", bootstrap]
                and command[5:7] == ["--role", "serial"]
                and command[command.index("--output") + 1] == str(self.folder)
                and command[command.index("--producer-commit") + 1] == author
                and command[command.index("--expected-runtime-commit") + 1] == self.owner.runtime_tuple["commit"]
                and command[command.index("--expected-hepta-commit") + 1] == self.owner.expected_hepta["commit"],
                "complete actual captured serial invocation differs")
        for stream in ("stdout", "stderr"):
            row = process[stream]
            require(row["path"] == "actual-serial." + stream
                    and pin(self.read(path.parent / row["path"])) == {key: row[key] for key in ("bytes", "sha256")},
                    "complete actual serial process stream differs")
        return process

    def check_original_inputs(self):
        source = json.loads(self.bound(ORIGINAL + "/INPUTS.json"), object_pairs_hook=self.api.unique)
        require(self.report["original_inputs"] == source, "complete original serial input inventory differs")
        self.originals = {}
        for name, row in source["files"].items():
            raw = self.bound(name)
            require(row == {**pin(raw), "mode": "100644", "git_blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()},
                "complete original serial Git member differs")
            self.originals[name] = raw

    def check_graph(self):
        view = self.folder / "candidate-source-view"
        self.profile_raw = self.read(view / PROFILE)
        self.profile = json.loads(self.profile_raw, object_pairs_hook=self.api.unique)
        old = json.loads(self.originals[PROFILE], object_pairs_hook=self.api.unique)
        restored = copy.deepcopy(self.profile)
        require(len(restored["members"]) == len(old["members"]) == 9, "complete nine-member serial profile required")
        for previous, current in zip(old["members"], restored["members"], strict=True):
            current.update(image_bytes=previous["image_bytes"], image_sha256=previous["image_sha256"])
        for key in ("compiler_custody", "compiler_custody_sha256", "compiler_mode"):
            del restored[key]
        restored.update(compiler_commit=old["compiler_commit"], compiler_sha256=old["compiler_sha256"])
        require(restored == old and self.profile["compiler_custody"] == self.report["compiler_custody"]
                and self.profile["compiler_custody_sha256"] == self.report["compiler_custody"]["pin"]["sha256"]
                and self.profile["compiler_mode"] == self.api.CURRENT_MODE
                and pin(self.profile_raw) == self.report["candidate_profile"],
                "whole original serial profile inverse differs")
        self.graph_raw = self.read(self.folder / "candidate-graph.json")
        graph = json.loads(self.graph_raw, object_pairs_hook=self.api.unique)
        require(set(graph) == {"members", "profile", "candidate_only"} and graph["candidate_only"] is True
                and graph["profile"] == self.profile["members"] and len(graph["members"]) == 9,
                "actual complete serial graph differs")
        records = self.report["members"]
        require(type(records) is dict and len(records) == 10, "nine serial owners and one independent fixture required")
        self.members, used, public_records = [], set(), []
        for number, (row, copied) in enumerate(zip(self.profile["members"], graph["members"], strict=True)):
            relative = Path(copied["manifest"])
            require(row["id"] == number and not relative.is_absolute() and ".." not in relative.parts
                    and set(copied) == {"manifest", "manifest_sha256"}, "actual serial member ordering or path differs")
            path = self.folder / relative
            require(str(path) in records and str(path) not in used, "unregistered actual serial member")
            used.add(str(path))
            source = self.bound(row["source"])
            member = self.base.member(path, records[str(path)], source)
            require(pin(member["manifest"])["sha256"] == copied["manifest_sha256"]
                    and pin(source)["sha256"] == row["source_sha256"]
                    and pin(member["image"]) == {"bytes": row["image_bytes"], "sha256": row["image_sha256"]},
                    "actual serial source, image, or copied manifest differs")
            self.members.append(member); public_records.append(records[str(path)])
        fixture = self.report["fixture"]
        path = Path(fixture["public_manifest"]["path"])
        require(set(records) - used == {str(path)}, "independent serial fixture or complete producer domain differs")
        self.fixture = self.base.member(path, records[str(path)], self.originals[FIXTURE])
        relation = {"kind": "complete-original-git-fixture", "role": "serial-entropy", "original_path": FIXTURE,
            "original": self.report["original_inputs"]["files"][FIXTURE],
            "whole_original_source_bytes_exact": True, "source_rewritten": False}
        member = records[str(path)]
        expected = {"schema": "hepta.runtime.current-authority-derived-member.v1",
            "runtime_source": self.owner.runtime_tuple, "compiler_custody": self.report["compiler_custody"],
            "source_relation": relation, "source": pin(self.fixture["source"]), "image": member["image"],
            "public_manifest": member["public_manifest"], "original_native_manifest": member["original_native_manifest"],
            "original_build_receipt": member["original_build_receipt"],
            "original_build_receipt_path": member["original_build_receipt_path"],
            "registered_current_source_entry": True, "original_producer_directory_unchanged": True,
            "native_compilation_executed": True, "native_target_executed": False, "production_activated": False}
        require(fixture == expected and self.document(self.folder / "source-registry/current-authority-serial-entropy.json") == expected,
                "whole independently compiled original entropy fixture relation differs")
        self.loaded = fixture_loaded(self.profile_raw, self.graph_raw, self.members, self.fixture)
        original = ast.parse(self.bound(ORIGINAL + "/qualify_images.py"))
        scopes = [ast.literal_eval(node.value) for node in original.body if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == "SCOPE" for target in node.targets)]
        require(len(scopes) == 1 and self.report["scope"] == scopes[0], "whole original serial scope differs")
        require(self.document(self.folder / "candidate-profile-relation.json") == {
            "original": pin(self.originals[PROFILE]), "current": pin(self.profile_raw),
            "source_and_capability_fields_unchanged": True, "current_images": public_records, "scope": scopes[0]},
            "complete original serial profile relation differs")

    def check_source_view(self):
        view = self.folder / "candidate-source-view"
        expected = {name.removeprefix(REFERENCE + "/"): raw for name, raw in self.originals.items()
                    if name.startswith(REFERENCE + "/tests/")}
        expected.update({row["source"]: self.originals[row["source"]] for row in self.profile["members"]})
        expected[PROFILE] = self.profile_raw
        path = CASE + "/native_support.py"
        namespace = {"ast": ast, "require": require, "pin": pin,
            "OLD_PROFILE": "1bc46dd775110425c5350efa66cc1ccef3d393cd190a335e6717e013b369e367",
            "OLD_FIXTURE_IMAGE": "e7fd77ba95a5f8ad13de09e1e06455437002b8305b5533b4f9ba9d7a97ed632d"}
        self.support_function = self.packing.complete_functions(self.bound(ORIGINAL + "/qualify_images.py"),
            ("derive_support",), namespace, "<complete-original-serial-support-projection>")
        expected[path], relation = namespace["derive_support"](expected[path], pin(self.profile_raw)["sha256"],
                                                               pin(self.fixture["image"])["sha256"])
        require(canonical(relation) == canonical(self.report["native_support_relation"]),
                "complete original serial support inverse differs")
        actual = self.inventory(view)
        require(actual == self.report["source_view"] == {name: pin(raw) for name, raw in expected.items()},
                "complete original serial source view membership differs")
        for name, raw in expected.items():
            require(self.read(view / name) == raw, "whole original serial source view bytes differ")
        self.view = view
        self.source_view = expected

    def check_executed_qualifier(self):
        current = self.document(self.folder / "CURRENT_G3_DRIVER.json")
        require(current["schema"] == "hepta.runtime.current-authority-g3-driver.v1"
                and current["status"] == "PASS" and current["role"] == "serial"
                and current["runtime_source"] == self.owner.runtime_tuple
                and current["compiler_custody"] == self.report["compiler_custody"]
                and current["original_qualification_status"] == self.report["status"]
                and current["original_gates_reused"] is True and current["production_activated"] is False
                and current["new_default_profile_published"] is False,
                "actual current serial driver qualification differs")
        author = current["qualification_author"]
        require({key: author[key] for key in ("commit", "tree", "files")} == self.report["qualification_author"],
                "actual complete serial qualification author differs")
        for name, record in author["files"].items():
            raw = self.bound(name)
            require(record == {**pin(raw), "mode": "100644", "git_blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}, "actual original serial author changed")
        names = {DRIVER, ORIGINAL + "/qualify_images.py"}
        require(set(author["current_driver_sources"]) == names, "actual serial driver source inventory differs")
        for name in names:
            raw = self.bound(name)
            require(author["current_driver_sources"][name] == {**pin(raw), "mode": "100644", "git_blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}, "actual complete serial driver source changed")
        driver = source_module("_captured_serial_qualifier", self.owner.runtime / DRIVER, self.bound(DRIVER))
        derived, relation = driver.derive("serial", self.bound(ORIGINAL + "/qualify_images.py"))
        require(self.read(self.folder / "executed-qualify_images.py") == derived
                and canonical(current["source_relations"]) == canonical({"qualify_images.py": relation}),
                "actual executed complete serial qualifier inverse differs")
        public = self.bound("scripts/public_current_member_compiler.py")
        require(current["actual_public_compiler_source"] == {**pin(public), "mode": "100644", "git_blob": hashlib.sha1(
            b"blob " + str(len(public)).encode() + b"\0" + public).hexdigest()}, "actual serial public compiler source differs")
        self.qualifier_relation = relation

    def process(self, label):
        row = self.document(self.folder / (label + ".process.json"))
        expected = [value for value in self.report["processes"] if value["label"] == label]
        require(len(expected) == 1 and row == expected[0]
                and row["schema"] == "hepta.runtime.current-authority-process.v1" and row["label"] == label
                and row["transport"] == "fork-inherited-actual-current-native-owner"
                and type(row["returncode"]) is int and row["returncode"] == 0 and row["timed_out"] is False
                and row["timeout_seconds"] == 60 and type(row["elapsed_ns"]) is int and 0 < row["elapsed_ns"] <= 61_000_000_000
                and type(row["pid"]) is int and row["pid"] == row["pgid"] > 1
                and row["parent_pid"] == self.driver_process["pid"]
                and row["owned_group_cleanup_attempted"] is True, "actual original serial fork or deadline differs")
        for stream in ("stdout", "stderr"):
            require(pin(self.read(self.folder / (label + "." + stream))) == row[stream],
                    "complete original serial fork stream differs")
        require(self.document(self.folder / label / "summary.json") == self.report["results"][label]
                and pin(self.read(self.folder / label / "summary.json")) == row["stdout"],
                "actual original serial summary or stdout attribution differs")
        return row

    def check_observations(self):
        require([row["label"] for row in self.report["processes"]] == ["native", "legacy"],
                "exact original serial process inventory required")
        reader = self.bound(READER)
        require(pin(reader) == READER_PIN, "whole original 493-call semantic reader differs")
        cases = source_module("_captured_serial_cases", self.owner.runtime / REFERENCE / CASE / "cases.py",
                              self.bound(REFERENCE + "/" + CASE + "/cases.py"))
        namespace = {"json": json, "gzip": gzip, "struct": struct, "read": self.read,
            "document": self.document, "require": require, "sha": lambda raw: pin(raw)["sha256"],
            "tree_files": self.inventory, "plan": cases.plan, "wire": cases.wire,
            "CAPACITY": cases.CAPACITY, "INVALID": cases.INVALID}
        native_functions = self.packing.complete_functions(reader, ("lines", "attributed", "native_evidence"),
            namespace, "<whole-original-493-call-semantic-reader>")
        native = namespace["native_evidence"](self.folder / "native", {"loaded_fixture": self.loaded}, self.process("native"))
        legacy_tree, legacy_proof = original_legacy_region(reader)
        source_aliases = {self.folder / "source/tests/hia_native/" / name:
                          self.view / "tests/hia_native/" / name
                          for name in ("test_caller_authority.py", "authority_native_harness.py")}
        legacy_namespace = {**namespace, "capture": self.folder, "build": {"loaded_fixture": self.loaded},
            "LEGACY_COUNTS": cases.LEGACY_COUNTS,
            "process": lambda root, label: self.process(label.removesuffix("-replay")),
            "read": lambda path: self.read(source_aliases.get(Path(path), Path(path)))}
        exec(compile(legacy_tree, "<whole-original-legacy-summary-reader>", "exec", dont_inherit=True), legacy_namespace)
        legacy_namespace["check_legacy"]()
        original = namespace["lines"](self.folder / "legacy/original-input.jsonl")
        expected = namespace["lines"](self.folder / "legacy/expected-original.jsonl")
        observations = self.document(self.folder / "legacy/private-observations.json")
        require(len(original) == len(expected) == 122, "whole original legacy reference domain differs")
        projection, projection_proof = original_legacy_projection(self.bound(REFERENCE + "/" + CASE + "/legacy.py"))
        projection_namespace = {"test": types.SimpleNamespace(CORPUS=original), "observations": observations}
        exec(compile(projection, "<whole-original-legacy-reference-projection>", "exec", dont_inherit=True), projection_namespace)
        require(projection_namespace["expected"] == expected, "complete original legacy observed reference projection differs")
        self.observation_proof = {"native": native, "whole_original_native_reader_functions": native_functions,
            "legacy": {"groups": 8, "rows": 122, "counts": cases.LEGACY_COUNTS, **legacy_proof, **projection_proof,
                "exact_original_source_path_translations": {str(a): str(b) for a, b in source_aliases.items()},
                "complete_legacy_reference_and_private_observations_retained": True,
                "legacy_per_call_borrowed_buffer_records_retained": False},
            "independently_reconstructed_loaded_fixture": self.loaded,
            "native_calls_executed_by_reader": 0, "original_rust_replay_executed_by_reader": False}

    def recheck(self):
        self.base.recheck()
        for folder in tuple(self.inventories):
            self.inventory(folder)

    def proof(self):
        self.recheck()
        return {"schema": "hia.current-serial-complete-producer-and-observation-readback.v1",
            "runtime_source": self.owner.runtime_tuple, "compiler_custody": self.report["compiler_custody"],
            "qualification": pin(self.report_raw), "actual_independent_producers": 10,
            "public_members": 9, "independent_entropy_fixture": True,
            "whole_original_source_view_exact": True, "whole_original_qualifier_relation": self.qualifier_relation,
            "observations": self.observation_proof, "new_native_target_calls": 0,
            "separate_nineteen_role_installation_qualified": False,
            "production_activated": False, "whole_public_runtime_qualified": False}
