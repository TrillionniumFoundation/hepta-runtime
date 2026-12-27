#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read back complete official modules at the existing compile/execute boundary.

Every selected module is reconciled against the current source and producer.
Cold B3 output is checked against its actual complete caller buffers. G3 output
passes the original full consumer/packer admission and both source inverses.
This reader neither compiles a replacement target nor inherits a service PASS.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def current_slot_result_source(legacy, current, catalog):
    """Bind the complete result owner to the actual installed catalog bytes.

    The retained result source embeds the historical catalog in eight u64
    literals. The installed current source must differ only in those literals;
    every original check, branch, buffer operation and result byte stays intact.
    This is source admission, never an image patch or a successful call receipt.
    """
    require(pin(legacy) == {"bytes": 349307,
                "sha256": "8dd62b3183a210c4c46738ffb4ca24945a730bfb657807da150b9a2e8899758b"},
            "complete retained result owner source differs")
    previous = b"96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
    selected = pin(catalog)["sha256"].encode()
    expected, edits = legacy, []
    for at in range(0, 64, 8):
        before = b'const() {"value":' + str(int.from_bytes(previous[at:at + 8], "little")).encode() + b'}'
        after = b'const() {"value":' + str(int.from_bytes(selected[at:at + 8], "little")).encode() + b'}'
        require(expected.count(before) == 1, "unique original catalog word required")
        expected = expected.replace(before, after, 1)
        edits.append((before, after))
    require(current == expected, "current result owner changed beyond the complete catalog identity")
    inverse = current
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, "unique selected catalog word required")
        inverse = inverse.replace(after, before, 1)
    require(inverse == legacy, "complete original result source inverse differs")
    return {"legacy_complete_source": pin(legacy), "current_complete_source": pin(current),
        "actual_complete_catalog": pin(catalog), "catalog_u64_words": 8,
        "complete_original_source_inverse_equal": True,
        "only_change": "eight embedded catalog SHA256 words from actual installed catalog bytes",
        "target_image_patched": False}


def current_schema_source(role, current, catalog, *, root, capture):
    """Reproduce the complete installed schema from its actual current catalog.

    The current catalog has changed beyond its identity words. Use its original
    complete schema authors, rather than changing the historical service source
    pin or teaching the caller to send a stale catalog. The official compiler's
    source loader binds these imports and all their dependencies before use.
    """
    require(role in ("input_schema", "output_schema")
            and type(current) is bytes and type(catalog) is bytes,
            "complete current input or output schema source required")
    contract = json.loads(catalog)
    names = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
             "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt",
             "hia_rollback", "hia_slot_status")
    require(contract["schema"] == "hepta.hia.agent-native-tool-catalog.v1"
            and tuple(row["name"] for row in contract["tools"]) == names,
            "complete original public schema ordinal domain differs")
    slot = json.dumps(contract["tools"][-1], sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()
    require(pin(slot)["sha256"] == "2e4fd83fe7e38c273182333e683b894266a11801fc9134dca3e7cdfc8fc9eb2c",
            "original complete slot input or output contract differs")
    from hepta import hia_agent_assembly as assembly
    if role == "input_schema":
        from tools import generate_hia_mcp_input_diagnostic as author
        relative = "tools/generate_hia_mcp_input_diagnostic.py"
    else:
        from tools import generate_hia_agent_schema as author
        relative = "tools/generate_hia_agent_schema.py"
    root = Path(root)
    author_path = root / relative
    assembly_path = root / "hepta/hia_agent_assembly.py"
    require(Path(author.__file__).resolve() == author_path
            and Path(assembly.__file__).resolve() == assembly_path,
            "current schema author escapes admitted compiler source")
    author_raw, assembly_raw = capture(author_path), capture(assembly_path)
    if role == "input_schema":
        document = author.document(author.source_program(catalog), "mcp_input_diagnostic")
    else:
        document = author.document(catalog, profile="response")
    reproduced = assembly.render_assembly(document).encode()
    require(reproduced == current,
            "complete current schema source differs from actual catalog author output")
    require(capture(author_path) == author_raw and capture(assembly_path) == assembly_raw,
            "current schema author changed during complete reproduction")
    return {"role": role, "current_complete_source": pin(current),
        "actual_complete_catalog": pin(catalog), "public_schema_ordinals": list(names),
        "original_slot_tool_sha256": pin(slot)["sha256"],
        "complete_current_schema_reproduced": True,
        "author": {"path": str(author_path), **pin(author_raw)},
        "assembly_renderer": {"path": str(assembly_path), **pin(assembly_raw)},
        "historical_schema_body_equivalence_claimed": False, "target_image_patched": False}


class Products:
    def __init__(self, compiler, g3, inputs, output):
        self.compiler, self.g3, self.inputs, self.output = compiler, g3, inputs, output
        output.mkdir(mode=0o700)
        self.retained, self.packers = [], {}
        self._bound_retained, self._bound_inputs = (), inputs
        self._bound_compiler, self._bound_context = compiler, compiler.context

    def read(self, path):
        return self.inputs.read(Path(path))

    def document(self, path):
        return self.g3.read_json(self.read(path))

    def record(self, row, path=None):
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256"}
                and type(row["bytes"]) is int, "complete explicit product record required")
        selected = Path(row["path"])
        require(selected.is_absolute() and selected.resolve(strict=True) == selected
                and (path is None or selected == path), "product record escapes its original producer")
        raw = self.read(selected)
        require(pin(raw) == {key: row[key] for key in ("bytes", "sha256")},
                "selected original producer record changed")
        return raw

    def check_inventory(self):
        require(self.compiler is self._bound_compiler and self.compiler.context is self._bound_context
                and self.inputs is self._bound_inputs and len(self.retained) == len(self._bound_retained)
                and all(actual is original for actual, original in zip(self.retained, self._bound_retained)),
                "original retained capture identity or inventory was replaced")

    def retain(self, captures):
        self.check_inventory()
        captures = tuple(captures)
        self.retained.extend(captures)
        self._bound_retained += captures

    def recheck(self):
        # The actual compiler rechecks this same context, including all source
        # inventories and physical predecessor bytes. Include it in this one
        # boundary's identity set; never retain the set or reuse a prior PASS.
        self.check_inventory()
        self.compiler._recheck()
        seen = {id(self._bound_context)}
        for capture in self.retained:
            if id(capture) not in seen:
                capture.recheck()
                seen.add(id(capture))
        self.inputs.recheck()

    def producer(self, descriptor, area):
        require(type(descriptor) is dict and set(descriptor) == {"schema", "record", "pin"}
                and descriptor["schema"] == "hepta.runtime.current-service-compiler-bootstrap.v2"
                and descriptor["record"] == str(area / "COMPILER_CUSTODY.json"),
                "original official compiler custody descriptor differs")
        record = {"path": descriptor["record"], **descriptor["pin"]}
        raw = self.record(record, area / "COMPILER_CUSTODY.json")
        authority = self.g3.read_json(raw)
        expected = self.compiler.authority
        require(set(authority) == set(expected)
                and {k: v for k, v in authority.items() if k != "slot_packer"}
                    == {k: v for k, v in expected.items() if k != "slot_packer"},
                "complete original cold, G3, source and adapter custody differs")
        if str(area) not in self.packers:
            packer = area / "current-slot-packer"
            proof = authority["slot_packer"]
            require(set(proof) == {"source", "compilation", "image", "slot_abi",
                    "actual_complete_image", "native_compile_calls"}
                    and type(proof["native_compile_calls"]) is int and proof["native_compile_calls"] == 6,
                    "complete original six-call HIA source packer required")
            source = self.record(proof["source"], self.compiler.hepta /
                "experiments/hia_compiler_owners_modular/slot_bridge.hepta")
            self.record(proof["compilation"], packer / "report.json")
            image = self.record(proof["image"], packer / "compiled.elf")
            actual, abi, retained = self.compiler.admission.admit_consumer(
                self.compiler.context, packer, proof["compilation"]["sha256"])
            require(actual == image and pin(actual) == proof["actual_complete_image"]
                    and abi == proof["slot_abi"] and self.read(packer / "input.hepta") == source,
                    "actual original packer bytes, ABI or complete source differs")
            self.retain(retained)
            self.packers[str(area)] = packer, proof["compilation"]["sha256"], pin(raw)
        else:
            require(self.packers[str(area)][2] == pin(raw), "original producer custody changed")
        return self.packers[str(area)][:2], pin(raw)

    def flat(self, folder, source, image, records):
        require(set(records) == {"compilation"}, "complete original B3 compilation receipt required")
        raw = self.record(records["compilation"], folder / "module.receipt.json")
        receipt = self.g3.read_json(raw)
        request = self.document(folder / "module.request.json")
        require(request == {"format": "flat-x86-64", "image": str(self.compiler.compiler),
                "image_sha256": self.compiler.profile["compiler"]["sha256"],
                "source": str(folder / "module.input.bin"), "source_sha256": pin(source)["sha256"],
                "capacity": 1 << 20, "workspace_size": 1 << 20, "workspace_fill": 0,
                "output": str(folder / "module.output.bin")},
                "complete original B3 native call request differs")
        output = self.read(folder / "module.output.bin")
        child = self.document(folder / "module.stdout.log")
        self.read(folder / "module.stderr.log")
        runner = self.compiler.compile_stage.__globals__["CHILD"]
        require(Path(runner).is_relative_to(self.compiler.hepta), "native caller escaped current compiler source")
        require(self.read(folder / "module.input.bin") == source and len(output) == 1 << 20
                and output[:len(image)] == image and receipt["output_sha256"] == pin(output)["sha256"]
                and receipt["runner_sha256"] == pin(self.read(runner))["sha256"]
                and all(receipt.get(key) == value for key, value in child.items()),
                "actual B3 source, complete output buffer, child result or runner differs")
        require(receipt["status"] == "returned" and type(receipt["abi_status"]) is int
                and receipt["abi_status"] == 0 and receipt["source_unchanged"] is True
                and receipt["forbidden_compiler_modules_loaded"] == []
                and receipt["artifact_sha256"] == receipt["image_sha256"]
                    == self.compiler.profile["compiler"]["sha256"]
                and receipt["source_sha256"] == receipt["input_sha256"] == pin(source)["sha256"]
                and type(receipt["input_bytes"]) is int and receipt["input_bytes"] == len(source)
                and all(type(receipt[key]) is int and receipt[key] == len(image)
                        for key in ("produced_bytes", "core_u32", "result_u64"))
                and receipt["produced_image"] == str(folder / "module.image.bin")
                and receipt["produced_sha256"] == pin(image)["sha256"]
                and receipt["format"] == "flat-x86-64" and receipt["return_encoding"] == "zero-extended-u32"
                and receipt["limits"] == {"address_bytes": 256 << 20, "core_dumpable": False,
                    "cpu_seconds": 10, "output_capacity": 1 << 20, "stack_bytes": 8 << 20,
                    "workspace_bytes": 1 << 20}, "original B3 result, source custody or native budget differs")
        return {"actual_complete_B3_caller_buffers_reconciled": True, "native_receipt": pin(raw)}

    def admit(self, role, selected, source):
        require(set(selected) == {"manifest", "component_report"}, "complete selected component evidence required")
        manifest_raw = self.record(selected["manifest"])
        manifest_path = Path(selected["manifest"]["path"])
        folder, area = manifest_path.parent, manifest_path.parents[2]
        require(manifest_path.name == "manifest.json" and folder.name == role
                and folder.parent.name == "modules-build", "original official module path differs")
        manifest = self.g3.read_json(manifest_raw)
        report_raw = self.record(selected["component_report"], area.parent / "COMPONENTS.json")
        report = self.g3.read_json(report_raw)
        require(report["schema"] == "hia.current-official-business-owner-components.v1"
                and report["status"] in ("THREE_CURRENT_OFFICIAL_BUSINESS_OWNERS_COMPILED_UNEXECUTED",
                                         "CURRENT_OFFICIAL_ROLE_COMPONENTS_COMPILED_UNEXECUTED")
                and report["target_entries_executed"] is False
                and report["components"][role]["manifest"] == selected["manifest"],
                "original component compilation did not complete independently")
        (packer, packer_sha), custody = self.producer(manifest["compiler_custody"], area)
        require(manifest["schema"] == "hepta.runtime.native-module.v2" and manifest["name"] == role
                and manifest["source"] == role + ".hepta" and self.read(folder / manifest["source"]) == source
                and manifest["source_sha256"] == pin(source)["sha256"] and manifest["image"] == "module.image.bin"
                and manifest["compiler_commit"] == self.compiler.source_identity["commit"]
                and manifest["compiler_custody_sha256"] == custody["sha256"]
                and report["compiler_custody"] == manifest["compiler_custody"]
                and manifest["abi"] == "hepta.runtime.borrowed-bytes.linux-x86_64.v1"
                and manifest["target"] == "linux-x86_64" and manifest["standalone"] is None
                and manifest["buffer_profile"] == "history.v1"
                and all(type(manifest[key]) is int for key in
                    ("entry_offset", "input_capacity", "output_capacity", "workspace_capacity"))
                and [manifest[key] for key in ("entry_offset", "input_capacity", "output_capacity", "workspace_capacity")]
                    == [0, 128 << 20, 128 << 20, 256 << 20],
                "complete current module source, compiler or ABI binding differs")
        image = self.read(folder / "module.image.bin")
        require(384 < len(image) <= 1 << 20 and not image.startswith(b"\x7fELF")
                and manifest["image_sha256"] == pin(image)["sha256"], "actual complete classic image differs")
        checked = self.compiler.assemble_program(source)
        plan = self.g3.source_plan(checked.as_dict(), self.compiler.contract["limits"])
        require(plan == self.document(folder / "ROUTE.json") and plan["producer_path"] == manifest["producer_path"],
                "original source selected another compiler route")
        records = manifest["producer_receipts"]
        if plan["producer_path"] == "cold-b3":
            proof = self.flat(folder, source, image, records)
        else:
            require(set(records) == {"compilation", "projection", "bridge"}, "complete current G3 producer records required")
            prior_projection = self.g3.read_json(self.record(records["projection"], folder / "PROJECTION.json"))
            reproduced = self.output / role
            reproduced.mkdir(mode=0o700)
            chosen = self.compiler.projection(source, checked, reproduced).read_bytes()
            new_projection = self.document(reproduced / "PROJECTION.json")
            require(prior_projection["compiler_custody_sha256"] == custody["sha256"]
                    and {k: v for k, v in prior_projection.items() if k != "compiler_custody_sha256"}
                        == {k: v for k, v in new_projection.items() if k != "compiler_custody_sha256"}
                    and self.read(folder / "projected.hepta") == chosen
                    and self.read(folder / "word64.hepta") == self.read(reproduced / "word64.hepta")
                    and self.read(folder / "consumer/input.hepta") == chosen,
                    "complete original ordered projection/inverse or actual compiler input differs")
            self.record(records["compilation"], folder / "consumer/report.json")
            self.record(records["bridge"], folder / "bridge/bridge.json")
            actual, proof, retained = self.compiler.admission.admit_bridge(self.compiler.context,
                folder / "bridge", records["bridge"]["sha256"], folder / "consumer",
                records["compilation"]["sha256"], packer, packer_sha)
            require(actual == image and proof["source_sha256"] == pin(chosen)["sha256"]
                    and proof["classic_entry_offset"] == 0 and proof["all_160_predecessor_calls_admitted"] is True,
                    "actual complete G3/native source packer product differs")
            self.retain(retained)
        self.retain((self.compiler.admission.EvidenceTree(folder, self.compiler.context.selection),))
        self.recheck()
        return image, {"original_source": pin(source), "actual_image": pin(image),
            "manifest": selected["manifest"], "independent_component_report": selected["component_report"],
            "original_compiler_custody": manifest["compiler_custody"], "producer_path": plan["producer_path"],
            "complete_product_admission": proof}
