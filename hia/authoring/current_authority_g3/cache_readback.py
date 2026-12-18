# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read the complete current cold cache cohort before a later behavior gate.

No target is compiled or executed here. Each of the twelve actual producers,
every cache copy, and the unchanged original composition verifier are read
again. The retained four-test program remains the evidence for its thirty
mutation calls and checkout calls; no missing borrowed arrays are invented.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import struct
import types

HERE = "authoring/current_authority_g3"
ORIGINAL = "authoring/current_authority"
RETAINED = "tests/hia_native/public_authority_ci/authority-retained"
REFERENCE = "tests/hia_native/public_authority_ci/owner-reference"
CACHE_PIN = {"bytes": 22074, "sha256": "270fffbced0ff7f73cb1ef80471d8df9342b52e15d4b89bb9590229b46e71f55"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def same(left, right):
    return encode(left) == encode(right)


def assignment(raw, name):
    found = [node for node in ast.walk(ast.parse(raw)) if isinstance(node, ast.Assign)
             and any((isinstance(target, ast.Name) and target.id == name)
                 or (isinstance(target, ast.Tuple) and any(isinstance(item, ast.Name) and item.id == name
                                                         for item in target.elts))
                 for target in node.targets)]
    require(len(found) == 1, "one complete original cache assignment required: " + name)
    return found[0].value


class CacheEvidence:
    def __init__(self, owner, args, api, io, support, packing_reader, packing_semantics,
                 cache_program, cache_members):
        require(type(owner) is api.CurrentPublicCompiler and owner._v2 is True,
                "an actual current multi-owner compiler is required")
        self.owner, self.api, self.io = owner, api, io
        self.files, self.stamps, self.inventories = {}, {}, {}
        self.folder = Path(args.cache).absolute()
        require(self.folder.resolve(strict=True) == self.folder and self.folder.is_dir(),
                "canonical actual cache output required")
        self.report_raw = self.read(self.folder / "QUALIFICATION.json")
        require(pin(self.report_raw)["sha256"] == args.cache_report_sha256,
                "actual complete cache report differs")
        self.report = report = self.document(self.folder / "QUALIFICATION.json")
        require(report["schema"] == "hepta.runtime.current-authority-cache-qualification.v2"
                and report["status"] == "CURRENT_NATIVE_ORIGINAL_PACKER_CACHE_CHECKOUT_PASS"
                and report["runtime_source"] == owner.runtime_tuple
                and report["source_binding"] == pin(owner.binding_raw)
                and {key: report["compiler"][key] for key in ("commit", "tree")} == owner.expected_hepta
                and report["compiler"]["mode"] == api.CURRENT_MODE
                and report["qualification_author"]["commit"] == args.cache_producer_commit
                and report["complete_actual_current_compile_products"] == 12
                and report["scope"]["original_four_packer_cache_checkout_tests_executed"] is True
                and report["scope"]["production_activated"] is False,
                "complete cache result belongs to another source or scope")
        self.packing = packing_reader.PackingEvidence(owner, args.packing, args.packing_report_sha256,
            args.packing_driver_report, args.packing_driver_report_sha256, args.packing_producer_commit, api)
        self.packing.behavior_proof = packing_semantics.check(self.packing)
        self.check_execution(args, support, cache_program)
        require(self.cache_sources[HERE + "/cache_cold_members.py"] == self.io.read(Path(cache_members.__file__)),
                "actual cache admission provider differs from the selected complete source")
        raw = self.bound("scripts/public_current_paired_audit.py")
        paired = io.captured("_controller_cache_original_producers", owner.runtime / "scripts/public_current_paired_audit.py", raw)
        descriptor = report["compiler_custody"]
        custody = self.document(descriptor["record"])
        require(pin(self.read(descriptor["record"])) == descriptor["pin"],
                "complete actual cache compiler descriptor differs")
        self.pair = paired.CompilerPair(owner,
            {"compiler_custody": descriptor, "compiler_dependency": report["compiler"]},
            owner._core.profile, owner._core.profile_raw, Path(descriptor["record"]).parent,
            Path(custody["cold_compiler"]["report"]["path"]),
            types.SimpleNamespace(require=require, identity=pin, unique=api.unique))
        self.cold = self.pair.read_record(self.pair.custody["cold_compiler"]["image"])
        proof = report["complete_current_cold_producer_readback"]
        require(proof["scope"] == cache_members.SCOPE and proof["compiler_custody"] == descriptor
                and proof["actual_cold_producer"] == pin(self.cold)
                and proof["single_pin_denotes_whole_multi_owner_compiler"] is False
                and len(proof["members"]) == 12,
                "complete actual twelve-member cold cohort differs")
        self.profile = cache_members.cohort_profile(self.packing.profile, pin(self.cold), encode)
        self.profile_raw = encode(self.profile)
        self.provenance = copy.deepcopy(self.packing.provenance)
        self.provenance["profile_sha256"] = pin(self.profile_raw)["sha256"]
        self.packer_source = self.packing.packer_source
        self.sources = {row["source"]: self.bound(row["source"]) for row in self.profile["members"]}
        self.sources["native/authority_packer.hepta"] = self.packer_source
        for name in ("scope_entropy_fixture.hepta", "scope_hex_transport.hepta"):
            self.sources["tests/hia_native/" + name] = self.bound(RETAINED + "/tests/hia_native/" + name)
        source_by_sha = {pin(raw)["sha256"]: (name, raw) for name, raw in self.sources.items()}
        require(len(source_by_sha) == len(self.sources) == 12,
                "twelve unambiguous complete original cache sources required")
        self.products, self.by_source = {}, {}
        for name, row in proof["members"].items():
            require(row["source"]["sha256"] in source_by_sha and row["producer_path"] == "cold-b3",
                    "a foreign or G3 cache source was selected")
            source_name, source = source_by_sha.pop(row["source"]["sha256"])
            product = self.member(name, row, source, cache_members)
            self.products[name], self.by_source[source_name] = product, product
        require(not source_by_sha, "an original cache source was omitted")
        self.source_view = self.reconstruct_view(cache_program)
        self.check_composition(packing_reader)
        self.check_scope(cache_program)
        self.recheck()

    def read(self, path):
        path = Path(path).absolute()
        info = path.lstat()
        stamp = tuple(getattr(info, name) for name in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
        raw = self.api.read(path)
        after = path.lstat()
        require(stamp == tuple(getattr(after, name) for name in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
                and (path not in self.files or (self.files[path] == raw and self.stamps[path] == stamp)),
                "complete physical cache evidence changed")
        self.files[path], self.stamps[path] = raw, stamp
        return raw

    def document(self, path):
        return json.loads(self.read(path), object_pairs_hook=self.api.unique)

    def bound(self, name):
        require(type(name) is str and name and not Path(name).is_absolute() and ".." not in Path(name).parts,
                "canonical Runtime source required")
        raw = self.read(self.owner.runtime / name)
        require(self.owner.binding["sources"].get(name) == pin(raw),
                "cache source is outside the complete Runtime binding")
        return raw

    def member(self, name, row, source, cache_members):
        require(type(name) is str and Path(name).name == name and name not in ("", ".", ".."),
                "one plain actual cache member name required")
        registration = row["registration"]
        public = Path(registration["public_manifest"]["path"])
        original_path = Path(registration["original_native_manifest"]["path"])
        require(public.is_relative_to(self.folder) and original_path.is_relative_to(self.folder)
                and registration["schema"] == "hepta.runtime.current-public-member.v2"
                and registration["runtime_source"] == self.owner.runtime_tuple
                and registration["compiler_dependency"] == self.report["compiler"]
                and registration["name"] == name and registration["source"] == pin(source)
                and registration["buffer_profile"] == "standard"
                and registration["complete_original_producer_directory_preserved"] is True,
                "actual cache member registration differs")
        original_raw = self.read(original_path)
        original = self.document(original_path)
        metadata = self.document(public)
        require(registration["public_manifest"] == {"path": str(public), **pin(self.read(public))}
                and registration["original_native_manifest"] == {"path": str(original_path), **pin(original_raw)}
                and self.document(public.parent / "CURRENT_PUBLIC_MEMBER.json") == registration
                and same(metadata, self.api.project_manifest(original, "standard"))
                and original["name"] == name and original["producer_path"] == "cold-b3",
                "complete current cache native projection differs")
        for item in (original, metadata):
            for key in ("source", "image"):
                require(type(item[key]) is str and Path(item[key]).name == item[key]
                        and item[key] not in ("", ".", ".."), "cache member basename escaped")
        image = self.read(original_path.parent / "module.image.bin")
        require(self.read(original_path.parent / original["source"]) == source
                and self.read(public.parent / metadata["source"]) == source
                and self.read(public.parent / metadata["image"]) == image
                and registration["image"] == row["image"] == pin(image)
                and registration["original_build_receipt_path"] == str(original_path.parent / "build.json")
                and registration["original_build_receipt"] == pin(self.read(original_path.parent / "build.json")),
                "full original cache source, image or build differs")
        actual = self.pair.admit_inner(original, image)
        require(same(actual, row["complete_original_producer"]),
                "original cold cache invocation differs from complete re-admission")
        rows = {}
        for path in sorted(original_path.parent.rglob("*")):
            require(not path.is_symlink(), "linked original cache producer member")
            if path.is_file(): rows[path.relative_to(original_path.parent).as_posix()] = self.read(path)
            else: require(path.is_dir(), "special original cache producer member")
        require({key: pin(value) for key, value in rows.items()} == row["original_inventory"],
                "whole original cache producer inventory differs")
        compatible = cache_members.compatibility_manifest(original, cold_sha=pin(self.cold)["sha256"],
            descriptor=self.report["compiler_custody"], name=name, source=source, image=image, pin=pin)
        receipt = json.loads(rows["module.receipt.json"], object_pairs_hook=self.api.unique)
        compatible_build = encode({"compile_receipt": receipt, "compiler_dependency": self.report["compiler"],
            "whole_runtime_replaced": False, "compiler_custody": self.report["compiler_custody"],
            "current_cold_cohort_scope": cache_members.SCOPE,
            "complete_original_build": json.loads(rows["build.json"], object_pairs_hook=self.api.unique)})
        require(row["compatibility_manifest"] == pin(encode(compatible))
                and row["compatibility_build"] == pin(compatible_build),
                "whole cold cache compatibility projection differs")
        folder = self.folder / "cache/modules" / name
        expected = {"manifest.json": encode(compatible), "build.json": compatible_build,
                    "current-native.original.json": original_raw}
        for filename, raw in rows.items():
            expected["current-producer/" + filename] = raw
            if filename not in ("manifest.json", "build.json"): expected[filename] = raw
        for filename, raw in expected.items():
            require(self.read(folder / filename) == raw, "complete copied cold cache product differs")
        self.inventory(folder, set(expected))
        return {"manifest": folder / "manifest.json", "metadata": compatible,
                "source": source, "image": image, "producer": actual}

    def inventory(self, folder, expected):
        folder = Path(folder).absolute()
        files = set()
        for path in folder.rglob("*"):
            require(not path.is_symlink() and path.resolve(strict=True) == path,
                    "linked copied cache evidence member")
            if path.is_file(): files.add(path.relative_to(folder).as_posix())
            else: require(path.is_dir(), "special copied cache evidence member")
        require(files == set(expected), "whole copied cache evidence inventory differs")
        require(folder not in self.inventories or self.inventories[folder] == files,
                "copied cache evidence inventory changed")
        self.inventories[folder] = files

    def check_execution(self, args, support, cache_program):
        report = self.report
        driver_raw = self.read(args.cache_driver_report)
        require(pin(driver_raw)["sha256"] == args.cache_driver_report_sha256,
                "actual cache orchestrator record differs")
        driver = json.loads(driver_raw, object_pairs_hook=self.api.unique)
        require(driver["schema"] == "hia-current-authority-cache-orchestrator.v1"
                and driver["status"] == "PASS"
                and driver["runtime_source"] == self.owner.runtime_tuple
                and driver["compiler_source"] == self.owner.expected_hepta
                and driver["author_commit"] == args.cache_producer_commit
                and driver["result_status"] == report["status"]
                and driver["qualification"] == {"path": "qualification/QUALIFICATION.json", **pin(self.report_raw)}
                and driver["actual_packing_report"] == pin(self.packing.report_raw),
                "cache orchestrator source, result or predecessor differs")
        parent = Path(args.cache_driver_report).absolute().parent
        require(self.folder == parent / "qualification"
                and pin(self.read(parent / "DRIVER_SOURCE.py")) == driver["driver_source"],
                "actual cache orchestrator source or output differs")
        processes = [row for row in driver["commands"] if row["label"] == "actual-cache"]
        require(len(processes) == 1, "one actual cache qualification process required")
        process = processes[0]
        require(process["started"] is True and process["timed_out"] is False
                and process["returncode"] == 0 and process["outer_timeout_seconds"] == 3600
                and type(process["pid"]) is int and process["pid"] == process["pgid"] > 1
                and type(process["parent_pid"]) is int and process["parent_pid"] > 1,
                "actual cache qualification process failed or changed its owner")
        for stream in ("stdout", "stderr"):
            row = process[stream]
            require(type(row["path"]) is str and Path(row["path"]).name == row["path"],
                    "cache process stream escaped")
            require(pin(self.read(parent / row["path"])) == {key: row[key] for key in ("bytes", "sha256")},
                    "complete actual cache process stream changed")
        current = self.document(self.folder / "CURRENT_G3_DRIVER.json")
        require(current["schema"] == "hia.current-authority-cache-driver.v1"
                and current["status"] == "PASS" and current["original_qualification_status"] == report["status"]
                and current["runtime_source"] == self.owner.runtime_tuple
                and current["compiler_custody"] == report["compiler_custody"]
                and current["qualification_author"]["commit"] == args.cache_producer_commit,
                "actual cache driver completion differs")
        qualifier = Path(driver["qualifier"]["path"])
        require(qualifier.is_absolute() and qualifier.parts[-3:] ==
                ("authoring", "current_authority_g3", "run_cache.py"),
                "actual cache qualifier path differs")
        author = qualifier.parents[2]
        require(support.git(author, "rev-parse", "HEAD").decode().strip() == args.cache_producer_commit
                and support.git(author, "rev-parse", "HEAD^{tree}").decode().strip() == driver["author_tree"]
                and not support.git(author, "status", "--porcelain=v1", "--untracked-files=all"),
                "actual cache qualifier checkout differs")
        names = {HERE + "/" + name for name in
            ("run_cache.py", "cache_cold_members.py", "run_os.py", "packing_readback.py", "packing_semantics.py")}
        names.update(ORIGINAL + "/" + name for name in
            ("qualify_images.py", "qualify_packing.py", "qualify_os.py", "qualify_clear.py", "qualify_cache.py", "CACHE_INPUTS.json"))
        require(set(current["actual_driver_sources"]) == names,
                "whole actual cache driver source inventory differs")
        self.cache_sources = {}
        for name in sorted(names):
            raw = self.read(author / name)
            require(support.git_file(author, args.cache_producer_commit, name) == current["actual_driver_sources"][name],
                    "actual cache driver source differs from its original Git object")
            self.cache_sources[name] = raw
        require(self.cache_sources[HERE + "/run_cache.py"] == self.io.read(Path(cache_program.__file__))
                and driver["qualifier"] == {"path": str(qualifier), **pin(self.cache_sources[HERE + "/run_cache.py"])},
                "selected complete cache program differs")
        raw = self.cache_sources[HERE + "/run_cache.py"]
        bootstrap = ("import sys\np=" + repr(str(qualifier)) + "\nr=" + repr(raw)
            + "\nsys.argv=[p,*sys.argv[1:]]\ng={'__name__':'__main__','__file__':p,'__package__':None,'__spec__':None}\n"
            + "exec(compile(r,p,'exec',dont_inherit=True),g)\n")
        argv = process["argv"]
        require(type(argv) is list and argv[1:5] == ["-I", "-B", "-c", bootstrap]
                and argv[argv.index("--output") + 1] == str(self.folder)
                and argv[argv.index("--producer-commit") + 1] == args.cache_producer_commit,
                "actual cache process did not execute its captured qualifier")
        self.original = self.bound(ORIGINAL + "/qualify_cache.py")
        require(pin(self.original) == CACHE_PIN, "complete original cache qualifier differs")
        derived, relation = cache_program.derive(self.original)
        require(self.read(self.folder / "executed-qualify_cache.py") == derived
                and same(current["source_relation"], relation),
                "whole actually executed cache qualifier or inverse differs")
        self.derived = derived
        result = self.document(self.folder / "packer.json")
        count_source = self.bound(RETAINED + "/scripts/hia_native_authority_qualification.py")
        counts = ast.literal_eval(assignment(count_source, "PACKER_COUNTS"))
        require(same(result, report["result"]) and same(result, current["result"])
                and same(result, driver["result"]) and result["status"] == "PASS"
                and type(result["tests_run"]) is int and result["tests_run"] == result["expected_tests"] == 4
                and same(result["counts"], counts) and same(result["expected_counts"], counts)
                and result["counts_match"] is True
                and all(type(result[key]) is int and result[key] == 0 for key in
                    ("failures", "errors", "skipped", "expected_failures", "unexpected_successes")),
                "complete original four-test cache count domain differs")
        child = self.document(self.folder / "packer.process.json")
        require(same(child, report["process"]) and same(child, current["process"])
                and same(child, driver["process"]) and child["timeout_seconds"] == 120
                and child["timed_out"] is False and child["returncode"] == 0
                and type(child["pid"]) is int and child["pid"] == child["pgid"] > 1
                and child["original_checkout_20_and_30_second_deadlines_unchanged"] is True,
                "actual unchanged 120-second cache child failed")
        for stream in ("stdout", "stderr"):
            require(pin(self.read(self.folder / ("packer." + stream))) == child[stream],
                    "complete original cache child stream differs")
        self.result, self.cache_child = result, child

    def reconstruct_view(self, cache_program):
        inputs = json.loads(self.bound(ORIGINAL + "/CACHE_INPUTS.json"), object_pairs_hook=self.api.unique)
        require(same(inputs, self.report["original_inputs"]), "complete original cache input declaration differs")
        captured = {}
        for name, expected in inputs["files"].items():
            raw = self.bound(name)
            actual = {**pin(raw), "git_blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                "mode": "100755" if (self.owner.runtime / name).stat().st_mode & 0o111 else "100644"}
            require(actual == expected, "complete original cache input object differs")
            captured[name] = raw
        namespace = {"ast": ast, "pin": pin, "require": require}
        nodes = [node for node in ast.parse(self.cache_sources[ORIGINAL + "/qualify_clear.py"]).body
                 if isinstance(node, ast.FunctionDef) and node.name == "derive"]
        require(len(nodes) == 1, "one original complete source inverse function required")
        tree = ast.Module(body=copy.deepcopy(nodes), type_ignores=[])
        ast.fix_missing_locations(tree)
        exec(compile(tree, "<original-cache-source-inverse>", "exec", dont_inherit=True), namespace)
        context = {"__builtins__": {}, "pin": pin, "compiler": self.owner,
            "profile_raw": self.profile_raw, "packer_source": self.packer_source,
            "provenance_raw": encode(self.provenance), "captured": captured,
            "original_builder": captured[RETAINED + "/scripts/hia_native_authority_build.py"],
            "RETAINED": RETAINED, "REFERENCE": REFERENCE,
            "clear_gate": types.SimpleNamespace(derive=namespace["derive"]),
            "rebase_loader": self.api.rebase_loader,
            "fixture_image": self.by_source["tests/hia_native/scope_entropy_fixture.hepta"]["image"]}
        evaluate = lambda name: eval(compile(ast.Expression(assignment(self.original, name)),
            "<whole-original-cache-assignment>", "eval"), context)
        context["builder_changes"] = evaluate("builder_changes")
        output, relations = {}, {}
        declarations = (("builder_raw", "builder"), ("build_raw", "original_build_declarations"),
            ("loader_raw", "sealed_loader"), ("qualification_raw", "qualification_profile"), ("harness_raw", "harness"))
        for name, key in declarations:
            raw, relation = evaluate(name)
            output[name], relations[key] = raw, relation
        require(same(relations, self.report["source_relations"]),
                "whole original cache source view inverse differs")
        expected = dict(self.sources)
        expected.update({"native/authority_profile.json": self.profile_raw,
            "native/authority_packer_provenance.json": encode(self.provenance),
            "scripts/hia_native_authority_build.py": output["builder_raw"],
            "scripts/hia_native_build.py": output["build_raw"],
            "scripts/hia_native_loader.py": output["loader_raw"],
            "scripts/hia_native_authority_qualification.py": output["qualification_raw"],
            "scripts/hia_native_authority_layout.py": captured[REFERENCE + "/scripts/hia_native_authority_layout.py"],
            "scripts/hia_native_entropy_qualification.py": captured[RETAINED + "/scripts/hia_native_entropy_qualification.py"],
            "tests/hia_native/test_authority_packer.py": captured[RETAINED + "/tests/hia_native/test_authority_packer.py"],
            "tests/hia_native/authority_native_harness.py": output["harness_raw"]})
        view = self.folder / "source-view"
        for name, raw in expected.items():
            require(self.read(view / name) == raw, "whole complete cache source-view derivation differs")
        self.inventory(view, set(expected))
        names = ast.literal_eval(assignment(captured[RETAINED + "/scripts/hia_native_authority_qualification.py"], "PACKER_SOURCES"))
        require(self.result["sources"] == {name: pin(expected[name])["sha256"] for name in names}
                and self.result["compiler_commit"] == self.owner.identity["commit"]
                and self.result["profile_sha256"] == pin(self.profile_raw)["sha256"]
                and self.result["compiler_sha256"] == pin(self.cold)["sha256"],
                "actual original cache test source or cold image observations differ")
        self.captured_inputs = captured
        self.view_relations = relations
        return expected

    def check_composition(self, packing_reader):
        paths = sorted((self.folder / "cache/composition").glob("*/manifest.json"))
        require(len(paths) == 1 and pin(self.read(paths[0])) == self.report["manifest"],
                "one complete actual cache composition required")
        self.composition_manifest = manifest = paths[0]
        require(pin(self.read(manifest)) == {"bytes": len(self.read(manifest)),
                "sha256": self.result["manifest_sha256"]}, "original cache test manifest differs")
        executable = self.read(manifest.parent / "native-authority.elf")
        require(executable == self.packing.executable and pin(executable) == self.report["executable"]
                and pin(executable)["sha256"] == self.result["executable_sha256"],
                "actual cache executable differs from its independent native pack")
        raw = self.source_view["scripts/hia_native_authority_build.py"]
        namespace = {"hashlib": hashlib, "json": json, "struct": struct,
                     "json_bytes": encode, "read": self.read}
        packing_reader.complete_functions(raw, ("sha", "require", "same", "admitted_profile", "make_frame", "_copied"),
            namespace, "<whole-original-cache-composition-functions>")
        namespace.update(PROFILE_SHA=pin(self.profile_raw)["sha256"],
            PACKER_SHA=pin(self.packer_source)["sha256"], PROVENANCE_SHA=pin(encode(self.provenance))["sha256"],
            HEPTA_COMMIT=self.owner.identity["commit"], Path=Path)
        profile, provenance, snapshots = namespace["admitted_profile"](self.folder / "source-view")
        require(same(profile, self.profile) and same(provenance, self.provenance),
                "original admitted cache profile differs")
        products = [self.by_source["native/authority_packer.hepta"]]
        products += [self.by_source[row["source"]] for row in profile["members"]]
        compiled = [(row["manifest"], row["metadata"], row["image"]) for row in products]
        frame = namespace["make_frame"](profile, [row[2] for row in compiled[1:]])
        require(frame == self.packing.frame, "complete cache pack input differs from the independent pack")
        capabilities = [{key: row[key] for key in ("id", "name", "source_sha256", "flags", "call_mask",
            "input_capacity", "output_capacity", "workspace_capacity")} for row in profile["members"]]
        key = pin(encode({"compiler": pin(self.cold)["sha256"], "members": capabilities,
                          "packer": pin(self.packer_source)["sha256"]}))["sha256"]
        require(manifest.parent.name == key, "original cache composition key differs")
        layout = self.io.captured("_cache_original_layout", self.folder / "source-view/scripts/hia_native_authority_layout.py",
                                  self.source_view["scripts/hia_native_authority_layout.py"])
        elf = {"hashlib": hashlib, "struct": struct}
        packing_reader.complete_functions(self.source_view["scripts/hia_native_entropy_qualification.py"],
            ("digest", "inspect_elf"), elf, "<whole-original-cache-ELF-inspector>")
        functions = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == "build_authority"]
        require(len(functions) == 1, "one complete original cache constructor required")
        verifiers = [node for node in functions[0].body if isinstance(node, ast.FunctionDef) and node.name == "verify"]
        require(len(verifiers) == 1, "one complete original cache verifier required")
        tree = ast.Module(body=copy.deepcopy(verifiers), type_ignores=[])
        ast.fix_missing_locations(tree)
        namespace.update(manifest_path=manifest, destination=manifest.parent, compiled=compiled, profile=profile, provenance=provenance,
            capability_table=capabilities, key=key, compiler_sha=pin(self.cold)["sha256"], snapshots=snapshots,
            source_root=self.folder / "source-view", frame=frame,
            validate_authority_layout=layout.validate_authority_layout, inspect_elf=elf["inspect_elf"],
            build=types.SimpleNamespace(_recheck=self.recheck))
        exec(compile(tree, "<complete-original-cache-verify>", "exec", dont_inherit=True), namespace)
        namespace["verify"]()
        self.original_verifier_ast = ast.dump(verifiers[0], include_attributes=False)

    def check_scope(self, cache_program):
        functions = [node for node in ast.parse(self.derived).body if isinstance(node, ast.FunctionDef) and node.name == "qualify"]
        body = next(node for node in functions[0].body if isinstance(node, ast.Try)).body
        starts = [i for i, node in enumerate(body) if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == "keys" for target in node.targets)]
        stops = [i for i, node in enumerate(body) if isinstance(node, ast.Assign)
                 and any(isinstance(target, ast.Tuple) and any(isinstance(item, ast.Name) and item.id == "harness_raw"
                     for item in target.elts) for target in node.targets)]
        require(len(starts) == len(stops) == 1 and stops[0] > starts[0],
                "whole original eight-member fixture assembly region differs")
        expected = {}
        def put(path, value):
            path = Path(path).absolute()
            require(path.is_relative_to(self.folder / "scope-fixture") and path not in expected,
                    "original scope assembler escaped or repeated an output")
            expected[path] = value if type(value) is bytes else encode(value)
        namespace = {"out": self.folder, "profile": self.profile, "captured": self.captured_inputs,
            "RETAINED": RETAINED, "pin": pin, "json": json, "read": self.read, "put": put,
            "compiler": self.owner, "manifest": self.composition_manifest,
            "fixture_manifest": self.by_source["tests/hia_native/scope_entropy_fixture.hepta"]["manifest"],
            "scope_root_manifest": self.by_source["tests/hia_native/scope_hex_transport.hepta"]["manifest"],
            "current_cache_state": lambda owner: types.SimpleNamespace(cold_identity=lambda: pin(self.cold))}
        tree = ast.Module(body=copy.deepcopy(body[starts[0]:stops[0]]), type_ignores=[])
        ast.fix_missing_locations(tree)
        exec(compile(tree, "<whole-original-cache-scope-assembly>", "exec", dont_inherit=True), namespace)
        require(len(expected) == 25, "complete eight-member fixture assembly required")
        for path, raw in expected.items():
            require(self.read(path) == raw, "complete actual scope fixture differs from its original assembly")
        self.inventory(self.folder / "scope-fixture", {p.relative_to(self.folder / "scope-fixture").as_posix() for p in expected})
        require(pin(self.read(self.folder / "scope-fixture/manifest.json")) == self.report["scope_fixture"],
                "actual original scope manifest observation differs")

    def recheck(self):
        self.pair.recheck()
        self.packing.recheck()
        for path in tuple(self.files): self.read(path)
        for folder, expected in tuple(self.inventories.items()): self.inventory(folder, expected)
        self.owner._recheck()

    def proof(self):
        self.recheck()
        return {"schema": "hia.current-cache-complete-readback.v1", "original_cache_report": pin(self.report_raw),
            "compiler_custody": self.report["compiler_custody"], "actual_cold_cohort_image": pin(self.cold),
            "whole_multi_owner_identity_replaced_by_single_image": False, "complete_actual_producers": 12,
            "source_view": {name: pin(raw) for name, raw in self.source_view.items()},
            "original_composition_verifier_ast": self.original_verifier_ast,
            "complete_original_source_view_inverses_exact": True,
            "complete_original_composition_verifier_ast_exact": True,
            "complete_original_scope_fixture_assembly_replayed_without_execution": True,
            "original_four_test_result": self.result, "original_test_process": self.cache_child,
            "new_target_native_calls": 0, "new_business_compilations": 0,
            "all_original_mutation_borrowed_arrays_retained": False}
