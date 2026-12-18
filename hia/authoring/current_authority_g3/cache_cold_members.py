# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""A fixed cold-B3 cohort under the complete current compiler custody.

The retained cache program consumes an explicit compatibility view. Each of
its twelve source programs must really compile through cold-B3; a G3 product
is refused. The complete current producer is retained, and the compatibility
view is checked against every original byte before the old checks execute.
The single compiler image identity describes this cohort only.
"""
from __future__ import annotations

import ast
import copy
from contextvars import ContextVar
import json
import os
from pathlib import Path
import threading
import types

ROLES = "authoring/current_authority_g3"
RETAINED = "tests/hia_native/public_authority_ci/authority-retained"
ABI = "hepta.runtime.borrowed-bytes.linux-x86_64.v1"
SCOPE = "actual-twelve-cold-b3-cache-members-only"


class CopyAdmission:
    """One provider's successfully admitted copies, with physical identity."""
    def __init__(self, io):
        self.io, self.files = io, {}
    @staticmethod
    def stamp(path):
        info = path.lstat()
        return tuple(getattr(info, key) for key in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
    def add(self, rows):
        captured = {}
        for path, expected in rows.items():
            identity = self.stamp(path)
            raw = self.io.read(path)
            require(raw == expected and self.stamp(path) == identity,
                    "successfully admitted cache copy changed during capture")
            captured[path] = (identity, raw)
        require(all(path not in self.files or self.files[path] == value for path, value in captured.items()),
                "previously admitted cache copy changed")
        self.files.update(captured)
    def recheck(self):
        for path, (identity, raw) in self.files.items():
            require(self.stamp(path) == identity and self.io.read(path) == raw and self.stamp(path) == identity,
                    "successfully admitted cache copy changed after admission")


class BuildCall:
    def __init__(self, owner):
        self.owner, self.pid, self.thread = owner, os.getpid(), threading.get_ident()
        self.closed, self.providers = False, []
        self.source_view = None
    def check(self):
        require(self.closed is False and os.getpid() == self.pid and threading.get_ident() == self.thread,
                "cache build admission cannot cross a thread or ended call")
    def recheck(self):
        self.check()
        if self.source_view is not None:
            self.source_view.recheck()
        for provider in self.providers:
            provider._copies.recheck()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def physical_recheck_program(raw, filename, class_name, method, replacements):
    """Preserve the complete physical reader while factoring named owner calls.

    Check the code that actually executed against its captured source first.
    Derive a private callback form without patching an object, method or module.
    Ordinary public admissions retain their original complete rechecks.
    """
    tree = ast.parse(raw, filename=filename)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name]
    require(len(classes) == 1, "one complete original physical reader class required")
    methods = [node for node in classes[0].body if isinstance(node, ast.FunctionDef) and node.name == "recheck"]
    require(len(methods) == 1 and not methods[0].decorator_list
            and [argument.arg for argument in methods[0].args.args] == ["self"]
            and not methods[0].args.posonlyargs and not methods[0].args.kwonlyargs
            and not methods[0].args.defaults and methods[0].args.vararg is None
            and methods[0].args.kwarg is None,
            "complete original physical reader signature differs")
    module_code = compile(raw, filename, "exec", dont_inherit=True)
    class_codes = [value for value in module_code.co_consts if isinstance(value, types.CodeType)
                   and value.co_name == class_name]
    require(len(class_codes) == 1, "one original captured physical reader code required")
    codes = [value for value in class_codes[0].co_consts if isinstance(value, types.CodeType)
             and value.co_name == "recheck"]
    require(len(codes) == 1 and isinstance(method, types.MethodType)
            and method.__func__.__code__ == codes[0]
            and method.__func__.__globals__.get("__file__") == filename,
            "physical reader did not execute the captured complete source")
    original = methods[0]
    current = copy.deepcopy(original)
    current.args.args.extend([ast.arg(arg="_cache_guard"), ast.arg(arg="_cache_pair")])
    def rewrite(node, edits):
        rows = {ast.dump(ast.parse(before, mode="eval").body, include_attributes=False):
                (before, ast.parse(after, mode="eval").body) for before, after in edits.items()}
        counts = {before: 0 for before in edits}
        class Calls(ast.NodeTransformer):
            def visit_Call(self, call):
                row = rows.get(ast.dump(call, include_attributes=False))
                if row is not None:
                    counts[row[0]] += 1
                    return ast.copy_location(copy.deepcopy(row[1]), call)
                return self.generic_visit(call)
        result = Calls().visit(node)
        require(all(count == 1 for count in counts.values()),
                "exact complete physical-reader owner callbacks required")
        return result
    current = rewrite(current, replacements)
    inverse = rewrite(copy.deepcopy(current), {after: before for before, after in replacements.items()})
    del inverse.args.args[-2:]
    require(ast.dump(inverse, include_attributes=False) == ast.dump(original, include_attributes=False),
            "whole original physical reader AST inverse differs")
    program = ast.Module(body=[ast.ImportFrom(module="__future__",
        names=[ast.alias(name="annotations")], level=0), current], type_ignores=[])
    ast.fix_missing_locations(program)
    namespace = dict(method.__func__.__globals__)
    exec(compile(program, filename, "exec", dont_inherit=True), namespace)
    return namespace["recheck"], {"class": class_name,
        "original_complete_method_ast": ast.dump(original, include_attributes=False),
        "derived_complete_method_ast": ast.dump(current, include_attributes=False),
        "owner_callback_replacements": replacements,
        "whole_original_physical_reader_ast_inverse_exact": True,
        "shared_methods_or_owner_state_modified": False}


def cohort_profile(profile, cold, encode):
    require(type(profile) is dict and "compiler_sha256" not in profile
            and type(profile.get("compiler_custody")) is dict
            and len(profile.get("members", ())) == 9,
            "actual complete multi-owner authority profile required")
    require(type(cold) is dict and set(cold) == {"bytes", "sha256"}
            and type(cold["bytes"]) is int and cold["bytes"] > 0,
            "actual cold image identity required")
    result = copy.deepcopy(profile)
    result.update(compiler_sha256=cold["sha256"], compiler_image_scope=SCOPE)
    inverse = copy.deepcopy(result)
    del inverse["compiler_sha256"], inverse["compiler_image_scope"]
    require(encode(inverse) == encode(profile), "complete packing capability inverse differs")
    return result


def compatibility_manifest(original, *, cold_sha, descriptor, name, source, image, pin):
    require(type(original) is dict and original.get("schema") == "hepta.runtime.native-module.v2"
            and original.get("producer_path") == "cold-b3"
            and original.get("compiler_custody") == descriptor
            and original.get("compiler_custody_sha256") == descriptor["pin"]["sha256"]
            and original.get("abi") == ABI and original.get("target") == "linux-x86_64"
            and original.get("name") == name and original.get("entry_offset") == 0
            and type(original["entry_offset"]) is int
            and original.get("standalone") is None
            and original.get("source") == name + ".hepta"
            and original.get("image") == "module.image.bin"
            and original.get("source_sha256") == pin(source)["sha256"]
            and original.get("image_sha256") == pin(image)["sha256"]
            and original.get("buffer_profile") == "history.v1"
            and tuple(original.get(k) for k in ("input_capacity", "output_capacity", "workspace_capacity"))
                == (128 << 20, 128 << 20, 256 << 20),
            "complete actual cold original manifest required")
    require(type(cold_sha) is str and len(cold_sha) == 64
            and type(source) is bytes and 0 < len(source) <= 1 << 20
            and type(image) is bytes and 0 < len(image) <= 1 << 20
            and not image.startswith(b"\x7fELF"), "bounded actual classic cold member required")
    return {"schema": "hepta.runtime.native-module.v1", "name": name,
        "abi": ABI, "target": "linux-x86_64", "compiler_commit": original["compiler_commit"],
        "compiler_sha256": cold_sha, "source": original["source"], "source_sha256": pin(source)["sha256"],
        "image": original["image"], "image_sha256": pin(image)["sha256"],
        "input_capacity": 8 << 20, "output_capacity": 8 << 20, "workspace_capacity": 32 << 20,
        "buffer_profile": "standard", "standalone": None, "qualification": "original_native_cold_admission",
        "current_compiler_custody": descriptor, "current_cold_cohort_scope": SCOPE,
        "current_original_native_manifest": copy.deepcopy(original),
        "whole_multi_owner_compiler_represented_as_single_image": False}


class CacheMembers:
    def __init__(self, owner, output, args, captured, api, io, packing_reader, semantics):
        require(type(owner) is api.CurrentPublicCompiler and owner._v2 is True,
                "actual current public compiler required for the fixed cache cohort")
        self.owner, self.output, self.api, self.io = owner, output, api, io
        self.packing = packing_reader.PackingEvidence(owner, args.packing, args.packing_report_sha256,
            args.packing_driver_report, args.packing_driver_report_sha256,
            args.packing_producer_commit, api)
        self.packing.behavior_proof = semantics.check(self.packing)
        self.descriptor = owner.bootstrap()
        path = owner.runtime / "scripts/public_current_paired_audit.py"
        raw = io.read(path)
        require(owner.binding["sources"]["scripts/public_current_paired_audit.py"] == api.pin(raw),
                "complete current producer reader is outside Runtime source binding")
        paired = io.captured("_cache_complete_original_producer_reader", path, raw)
        self.pair = paired.CompilerPair(owner, {"compiler_custody": self.descriptor,
            "compiler_dependency": owner.identity}, owner._core.profile, owner._core.profile_raw,
            owner._core.area, owner._core.cold,
            types.SimpleNamespace(require=api.require, identity=api.pin, unique=api.unique))
        self.cold_record = self.pair.custody["cold_compiler"]["image"]
        self.cold_raw = self.pair.read_record(self.cold_record)
        require(api.pin(self.cold_raw) == owner._core.profile["compiler"], "selected actual cold compiler differs")
        self.profile = cohort_profile(self.packing.profile, api.pin(self.cold_raw), api.encode)
        self.profile_raw = api.encode(self.profile)
        # Only the profile identity changes; every actual mechanical ELF
        # offset and original adapter provenance value is preserved.
        self.provenance = copy.deepcopy(self.packing.provenance)
        self.provenance["profile_sha256"] = api.pin(self.profile_raw)["sha256"]
        inverse = copy.deepcopy(self.provenance)
        inverse["profile_sha256"] = self.packing.provenance["profile_sha256"]
        require(api.encode(inverse) == api.encode(self.packing.provenance),
                "whole native packing provenance inverse differs")
        self.provenance_raw = api.encode(self.provenance)
        self.packer_source = self.packing.packer_source
        view = output / "source-view"
        self.sources = {str(view / row["source"]): captured[row["source"]] for row in self.profile["members"]}
        self.sources[str(view / "native/authority_packer.hepta")] = self.packer_source
        for name in ("scope_entropy_fixture.hepta", "scope_hex_transport.hepta"):
            self.sources[str(view / "tests/hia_native" / name)] = captured[RETAINED + "/tests/hia_native/" + name]
        require(len(self.sources) == 12, "exact nine authority members, packer, and two fixtures required")
        self.products, self.proofs, self.manifests = {}, {}, {}
        self.captured = {path: raw}
        packing_path = Path(packing_reader.__file__)
        packing_raw = io.read(packing_path)
        self.captured[packing_path] = packing_raw
        self.pair_physical, pair_relation = physical_recheck_program(raw, str(path), "CompilerPair",
            self.pair.recheck, {"self.build._recheck()": "_cache_guard(self.build)"})
        require(self.packing.pair.recheck.__func__.__code__ == self.pair.recheck.__func__.__code__,
                "both independently admitted original pair readers must be identical")
        self.packing_physical, packing_relation = physical_recheck_program(packing_raw, str(packing_path),
            "PackingEvidence", self.packing.recheck,
            {"self.pair.recheck()": "_cache_pair(self.pair)",
             "self.owner._recheck()": "_cache_guard(self.owner)"})
        self.physical_relations = {"pair": {"source": api.pin(raw), **pair_relation},
                                  "packing": {"source": api.pin(packing_raw), **packing_relation}}
        self.provider_bound = False
        self.view = None
        self.build_call = ContextVar("current-cache-build-call", default=None)
        self.recheck()

    def recheck(self):
        # Exactly one complete compiler/source/producer scan here. Every
        # original build call brackets its body with this complete operation.
        # The two original physical-reader bodies below remain complete; only
        # their duplicate calls to this same owner are factored into guards.
        self.owner._recheck()
        def guard(owner):
            require(owner is self.owner and self.owner._core.descriptor == self.descriptor,
                    "physical cache reader belongs to another complete compiler")
        self._physical_recheck(guard)

    def _physical_recheck(self, guard):
        guard(self.owner)
        self.pair_physical(self.pair, guard, None)
        self.packing_physical(self.packing, guard,
            lambda pair: self.pair_physical(pair, guard, None))
        require(self.owner._core.descriptor == self.descriptor
                and self.pair.read_record(self.cold_record) == self.cold_raw
                and all(self.io.read(path) == raw for path, raw in self.captured.items()),
                "current fixed cache source or complete original producer changed")
        require(self.view is None or all(self.io.read(Path(name)) == raw for name, raw in self.view.items()),
                "complete original cache source view changed")
        guard(self.owner)

    def recheck_in_call(self, call):
        def guard(owner):
            call.check()
            require(call.owner is self and self.build_call.get() is call and owner is self.owner
                    and self.owner._core.descriptor == self.descriptor,
                    "physical cache checks escaped the current original build call")
        guard(self.owner)
        self._physical_recheck(guard)
        call.recheck()

    def capture(self, path, expected=None):
        path = Path(path).absolute()
        raw = self.io.read(path)
        require(expected is None or raw == expected, "complete current cache producer bytes differ")
        require(path not in self.captured or self.captured[path] == raw, "cache source changed before capture")
        self.captured[path] = raw
        return raw

    def cold_identity(self):
        self.recheck()
        return self.api.pin(self.cold_raw)

    def compile(self, name, path):
        require(type(name) is str and name not in self.products
                and str(path) in self.sources and self.io.read(path) == self.sources[str(path)],
                "one exact fixed cache source required")
        raw = self.capture(path, self.sources[str(path)])
        self.recheck()
        manifest = self.owner._compile_admitted(name, path, raw, "standard")
        metadata = self.owner.admit_member(manifest)
        registration = self.owner.manifests[str(manifest)]
        original_path = Path(registration["original_native_manifest"]["path"])
        original_raw = self.capture(original_path)
        original = json.loads(original_raw, object_pairs_hook=self.api.unique)
        require(metadata["producer_path"] == original["producer_path"] == "cold-b3"
                and registration["source"] == self.api.pin(raw)
                and registration["complete_original_producer_directory_preserved"] is True,
                "cache compatibility requires actual cold-B3 production; G3 is refused")
        image = self.capture(original_path.parent / "module.image.bin")
        proof = self.pair.admit_inner(original, image)
        require(proof["producer_path"] == "cold-b3"
                and proof["complete_cold_producer"]["source"] == self.api.pin(raw)
                and proof["complete_cold_producer"]["published_image"] == self.api.pin(image)
                and proof["complete_cold_producer"]["compiler"] == self.api.pin(self.cold_raw),
                "complete actual cold cache producer readback differs")
        rows = {}
        for item in sorted(original_path.parent.rglob("*")):
            require(not item.is_symlink(), "cold cache producer contains a symbolic link")
            if item.is_file(): rows[item.relative_to(original_path.parent).as_posix()] = self.capture(item)
            else: require(item.is_dir(), "cold cache producer contains a special file")
        require(rows[original["source"]] == raw and rows["module.input.bin"] == raw
                and len(rows["module.output.bin"]) == 1 << 20
                and rows["module.output.bin"][:len(image)] == image,
                "complete real cold cache input/output relation differs")
        compatible = compatibility_manifest(original, cold_sha=self.api.pin(self.cold_raw)["sha256"],
            descriptor=self.descriptor, name=name, source=raw, image=image, pin=self.api.pin)
        receipt = json.loads(rows["module.receipt.json"], object_pairs_hook=self.api.unique)
        compatible_record = {"compile_receipt": receipt, "compiler_dependency": self.owner.identity,
            "whole_runtime_replaced": False, "compiler_custody": self.descriptor,
            "current_cold_cohort_scope": SCOPE, "complete_original_build": json.loads(rows["build.json"], object_pairs_hook=self.api.unique)}
        self.products[name] = {"path": str(path), "rows": rows, "compatible": compatible,
            "compatible_build": self.api.encode(compatible_record), "original_manifest": original_raw}
        self.manifests[name] = manifest
        self.proofs[name] = {"complete_original_producer": proof, "registration": registration,
            "source": self.api.pin(raw), "image": self.api.pin(image), "producer_path": "cold-b3",
            "original_inventory": {key: self.api.pin(value) for key, value in rows.items()},
            "compatibility_manifest": self.api.pin(self.api.encode(compatible)),
            "compatibility_build": self.api.pin(self.api.encode(compatible_record)), "target_native_calls": 0}
        self.recheck()
        return self.products[name]

    def provider(self, native_sources, original_source_view, produced):
        require(self.provider_bound is False and native_sources == self.sources and produced == {},
                "one complete original source-view provider required")
        self.provider_bound = True
        self.view = original_source_view
        state, owner, io, api = self, self.owner, self.io, self.api
        class CurrentCacheBuild:
            def __init__(self, hepta, build_root):
                self._call = state.build_call.get()
                if self._call is not None:
                    self._call.check()
                    require(self._call.owner is state, "cache copy admission belongs to another owner")
                require(Path(hepta).resolve(strict=True) == owner.hepta, "cache compiler source differs")
                self.root = Path(build_root).absolute()
                self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
                require(self.root.resolve(strict=True) == self.root
                        and not self.root.is_relative_to(owner.runtime)
                        and not self.root.is_relative_to(owner.hepta), "independent cache output required")
                self.identity = owner.identity
                self._copies = CopyAdmission(io)
                if self._call is not None:
                    self._call.providers.append(self)
                self._recheck()
            def bootstrap(self):
                # The original constructor owns complete entry/exit rechecks.
                # This private metadata method returns only the exact cold
                # file; every original checked_flat call reads it in full.
                if self._call is not None: self._call.check()
                require(state.pair.read_record(state.cold_record) == state.cold_raw,
                        "actual cache cold producer changed")
                return Path(state.cold_record["path"])
            def _recheck(self):
                if self._call is not None: self._call.check()
                self._copies.recheck()
                if self._call is None:
                    state.recheck()
                else:
                    state.recheck_in_call(self._call)
                require(all(io.read(Path(name)) == raw for name, raw in original_source_view.items()),
                        "complete original cache source view changed")
                self._copies.recheck()
            def verify_current_manifest(self, path, metadata):
                if self._call is not None: self._call.check()
                path = Path(path).absolute()
                require(path.parent.parent == self.root / "modules" and path.name == "manifest.json",
                        "cache compatibility path escaped the original module layout")
                name = path.parent.name
                require(name in state.products, "cache product was not actually compiled")
                product = state.products[name]
                copies = {path: api.encode(metadata),
                    path.parent / "current-native.original.json": product["original_manifest"],
                    path.parent / "build.json": product["compatible_build"]}
                require(api.encode(metadata) == api.encode(product["compatible"])
                        and io.read(path.parent / "current-native.original.json") == product["original_manifest"]
                        and io.read(path.parent / "build.json") == product["compatible_build"],
                        "complete current cold compatibility projection differs")
                for filename, raw in product["rows"].items():
                    require(io.read(path.parent / "current-producer" / filename) == raw,
                            "complete copied current cold producer differs")
                    copies[path.parent / "current-producer" / filename] = raw
                    if filename not in ("manifest.json", "build.json"):
                        require(io.read(path.parent / filename) == raw, "cache flat producer byte differs")
                        copies[path.parent / filename] = raw
                self._copies.add(copies)
            def compile(self, name, source_path, standalone=None):
                if self._call is not None: self._call.check()
                path = Path(source_path).resolve(strict=True)
                require(standalone is None and str(path) in state.sources
                        and io.read(path) == state.sources[str(path)], "cache compilation source is outside fixed cohort")
                product = state.products[name] if name in state.products else state.compile(name, path)
                require(product["path"] == str(path), "cache compile name reused for another source")
                produced[name] = (str(path), product["rows"])
                folder = self.root / "modules" / name
                folder.mkdir(parents=True, mode=0o700)
                def put(target, raw):
                    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    require(target.parent.resolve(strict=True) == target.parent, "cache copied producer parent differs")
                    api.write(target, raw)
                    require(io.read(target) == raw, "cache copied producer writeback differs")
                for filename, raw in product["rows"].items():
                    put(folder / "current-producer" / filename, raw)
                    if filename not in ("manifest.json", "build.json"): put(folder / filename, raw)
                put(folder / "current-native.original.json", product["original_manifest"])
                put(folder / "build.json", product["compatible_build"])
                manifest = folder / "manifest.json"
                put(manifest, api.encode(product["compatible"]))
                self.verify_current_manifest(manifest, product["compatible"])
                return manifest
        return CurrentCacheBuild

    def install_builder(self, builder):
        require(self.provider_bound and not hasattr(self, "original_builder"),
                "one complete original cache constructor required")
        original = builder.build_authority
        self.original_builder = original
        def checked(*args, **kwargs):
            # The original constructor enters the provider before any flat
            # admission or native mapping. Its original body remains intact.
            # Also recheck every original producer when that body rejects a
            # deliberately mutated cache before reaching its normal epilogue.
            require(self.build_call.get() is None, "nested cache build admission is not permitted")
            call = BuildCall(self)
            token = self.build_call.set(call)
            try:
                self.recheck()
                call.source_view = CopyAdmission(self.io)
                call.source_view.add({Path(path): raw for path, raw in (self.view or {}).items()})
                return original(*args, **kwargs)
            finally:
                try:
                    failures = []
                    for check in (call.recheck, self.recheck, call.recheck):
                        try:
                            check()
                        except BaseException as error:
                            failures.append(error)
                    if failures:
                        for extra in failures[1:]:
                            failures[0].add_note("Additional complete cache exit refusal: " + repr(extra))
                        raise failures[0]
                finally:
                    call.closed = True
                    self.build_call.reset(token)
        builder.build_authority = checked

    def fixture(self, image):
        name = "current-cache-entropy-fixture"
        require(name in self.products and self.products[name]["path"] in self.sources
                and self.products[name]["rows"]["module.image.bin"] == image
                and self.proofs[name]["producer_path"] == "cold-b3",
                "fresh complete entropy fixture was not actually produced by the admitted cold compiler")
        self.recheck()

    def proof(self):
        require(len(self.products) == len(self.sources) == 12
                and {row["path"] for row in self.products.values()} == set(self.sources),
                "complete actual twelve-member cold cache cohort required")
        self.recheck()
        return {"scope": SCOPE, "compiler_custody": self.descriptor,
            "actual_cold_producer": self.api.pin(self.cold_raw), "members": self.proofs,
            "single_pin_denotes_whole_multi_owner_compiler": False,
            "whole_original_packing_profile_inverse_exact": True,
            "whole_original_adapter_provenance_inverse_exact": True,
            "complete_physical_reader_relations": self.physical_relations,
            "each_original_build_bracketed_by_complete_owner_rechecks": True,
            "temporary_owner_admission_shared_across_calls": False,
            "packing_full_buffer_relation": self.packing.buffer_proof,
            "packing_behavior_readback": self.packing.behavior_proof,
            "native_calls_by_reader": 0}
