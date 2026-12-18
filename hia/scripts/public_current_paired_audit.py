# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Recheck both actual inner audit images and the outer current G3 owner.

This is an admission adapter for an already constructed service. It does not
compile or execute the targets and does not grant public behavior qualification.
The ordinary v1 paired admission remains in public_nine_build unchanged.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import types

import public_current_member_compiler as current_api


def sha(raw):
    return current_api.pin(raw)["sha256"]


class CompilerPair:
    """Bind two independently constructed compilers to one actual source chain."""
    def __init__(self, build, service, profile, profile_raw, construction, cold, helper):
        self.build, self.helper = build, helper
        self.physical, self.retained = {}, []
        require, pin = helper.require, helper.identity
        require(type(build) is current_api.CurrentPublicCompiler and build._v2 is True,
                "paired v2 requires the admitted current public compiler")
        build._recheck()
        self.core = build._core
        require(profile.get("schema") == "hepta.runtime.public-hia-service-compiler.v2"
                and profile.get("mode") == current_api.CURRENT_MODE
                and self.core.profile_raw == profile_raw
                and "compiler" not in service,
                "paired v2 compiler profile or source selection differs")
        self.descriptor = service.get("compiler_custody")
        self.raw, self.custody = self.read_descriptor(self.descriptor)
        require(Path(self.descriptor["record"]) == construction / "COMPILER_CUSTODY.json",
                "paired compiler custody is not the constructed service record")
        dependency = service["compiler_dependency"]
        require(dependency == {"commit": profile["source_commit"], "tree": profile["source_tree"],
                "admission": self.descriptor["pin"],
                "compiler_custody_sha256": self.descriptor["pin"]["sha256"],
                "mode": current_api.CURRENT_MODE},
                "paired service compiler dependency differs")
        self.outer_descriptor = build.bootstrap()
        _, outer = self.read_descriptor(self.outer_descriptor)
        require(set(self.custody) == set(outer)
                and all(value == outer[name] for name, value in self.custody.items()
                        if name != "slot_packer")
                and self.custody["source_identity"] == build.expected_hepta
                and self.custody["source_manifest"] == self.core.sources
                and self.custody["all_original_16_stages_160_calls_admitted"] is True
                and self.custody["whole_public_runtime_qualified"] is False
                and self.custody["production_activated"] is False,
                "inner and outer complete current compiler lineages differ")
        cold_record = self.custody["cold_compiler"]["report"]
        require(type(cold_record) is dict and cold_record.get("path") == str(cold)
                and self.read_record(cold_record) == self.read(cold)
                and self.custody["cold_compiler"]["image"]["sha256"] == profile["compiler"]["sha256"],
                "paired original cold report or B3 seed differs")
        slot = self.custody["slot_packer"]
        require(set(slot) == set(outer["slot_packer"])
                and slot["source"] == outer["slot_packer"]["source"]
                and slot["native_compile_calls"] == 6,
                "paired complete HIA slot packer source differs")
        for name in ("source", "compilation", "image"):
            self.read_record(slot[name])
        self.packer_folder = Path(slot["compilation"]["path"]).parent
        self.packer_sha = slot["compilation"]["sha256"]
        image, abi, captures = self.core.admission.admit_consumer(
            self.core.context, self.packer_folder, self.packer_sha)
        self.retained.extend(captures)
        require(pin(image) == slot["actual_complete_image"] == outer["slot_packer"]["actual_complete_image"]
                and abi == slot["slot_abi"]
                and image == self.read_record(slot["image"]),
                "paired HIA slot packer actual source compilation differs")
        self.recheck()

    def read(self, path):
        path = Path(path)
        raw = current_api.read(path)
        self.helper.require(path not in self.physical or self.physical[path] == raw,
                            "paired physical input changed while checking")
        self.physical[path] = raw
        return raw

    def read_record(self, row):
        raw = current_api.read_pinned_record(row)
        self.helper.require(self.read(Path(row["path"])) == raw,
                            "paired producer record changed after its pin check")
        return raw

    def read_descriptor(self, descriptor):
        require = self.helper.require
        require(type(descriptor) is dict and set(descriptor) == {"schema", "record", "pin"}
                and descriptor["schema"] == "hepta.runtime.current-service-compiler-bootstrap.v2"
                and type(descriptor["pin"]) is dict and set(descriptor["pin"]) == {"bytes", "sha256"},
                "paired explicit current compiler descriptor differs")
        raw = self.read_record({"path": descriptor["record"], **descriptor["pin"]})
        record = json.loads(raw, object_pairs_hook=self.helper.unique)
        require(record.get("schema") == "hepta.runtime.current-service-compiler-custody.v2"
                and record.get("mode") == current_api.CURRENT_MODE,
                "paired current compiler custody schema differs")
        return raw, record

    def admit_inner(self, manifest, image):
        result = current_api.admit_current_manifest(manifest, self.descriptor,
            self.build.expected_hepta, self.core.sources)
        records = manifest["producer_receipts"]
        for row in records.values():
            json.loads(self.read_record(row), object_pairs_hook=self.helper.unique)
        if manifest["producer_path"] == "recursive-bool-g3":
            projection = self.admit_g3_projection(manifest, image)
            packed, metadata, captures = self.core.admission.admit_bridge(self.core.context,
                Path(records["bridge"]["path"]).parent, records["bridge"]["sha256"],
                Path(records["compilation"]["path"]).parent, records["compilation"]["sha256"],
                self.packer_folder, self.packer_sha)
            self.retained.extend(captures)
            self.helper.require(packed == image, "paired actual HIA bridge image differs")
            self.helper.require(metadata["source_sha256"] == projection["projected_source"]["sha256"],
                                "paired actual consumer source differs from the complete projection")
            result["complete_original_source_projection"] = projection
        else:
            result["complete_cold_producer"] = self.admit_cold_inner(manifest, image)
        return result

    def projection_adapters(self):
        """Execute the already captured, same-lineage lowering source bytes."""
        self.build._recheck()
        if not hasattr(self, "lowering_adapters"):
            self.lowering_adapters = {}
            for name in ("service_word64/project_word64_v1.py",
                         "service_word64/project_word64_workspace.py",
                         "service_bulk/project_buffer_fill_range.py"):
                captured = self.core.adapters[name]
                row = captured.record()
                raw = captured.raw
                self.helper.require(row == self.custody["adapters"][name]
                                    and current_api.pin(raw) == {key: row[key] for key in ("bytes", "sha256")}
                                    and self.read_record(row) == raw,
                                    "paired lowering executable source differs from captured custody")
                module = types.ModuleType("paired_captured_" + name.replace("/", "_").replace(".", "_"))
                module.__file__ = row["path"]
                exec(compile(raw, row["path"], "exec", dont_inherit=True), module.__dict__)
                self.lowering_adapters[name] = module
        self.build._recheck()
        return self.lowering_adapters

    def admit_g3_projection(self, manifest, image):
        """Reproduce all source lowering before admitting the consumer's image.

        Both transformations execute their captured original adapters, including
        complete-document inverse checks. No producer file is written or copied.
        """
        require, pin = self.helper.require, self.helper.identity
        records = manifest["producer_receipts"]
        projection_path = Path(records["projection"]["path"])
        folder = projection_path.parent
        consumer = Path(records["compilation"]["path"]).parent
        require(projection_path.name == "PROJECTION.json"
                and Path(records["compilation"]["path"]) == folder / "consumer/report.json"
                and Path(records["bridge"]["path"]) == folder / "bridge/bridge.json",
                "paired complete projection and producer layout differs")
        tree = self.core.admission.EvidenceTree(folder, self.core.context.selection)
        document = lambda path: json.loads(self.read(path), object_pairs_hook=self.helper.unique)
        for key in ("source", "image"):
            value = manifest.get(key)
            require(type(value) is str and Path(value).name == value and value not in ("", ".", ".."),
                    "paired complete G3 member path differs")
        source = self.read(folder / manifest["source"])
        require(0 < len(source) <= 1 << 20 and manifest["source_sha256"] == sha(source)
                and type(image) is bytes and 0 < len(image) <= 1 << 20
                and self.read(folder / manifest["image"]) == image and manifest["image_sha256"] == sha(image)
                and document(folder / "manifest.json") == manifest,
                "paired complete G3 original source, manifest or published image differs")
        checked = self.core.assemble_program(source)
        original = checked.as_dict()
        adapters = self.projection_adapters()
        canonical = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"),
                                              allow_nan=False).encode()
        if original["schema"] == "hepta.hia.program.v8":
            word_checked, word_raw = checked, source
            word_proof = {"schema": "hepta.runtime.current-service-v8-identity.v1",
                "profile": "complete-v8-identity.v1", "operation_mapping": [],
                "original_canonical_document": pin(canonical(original)),
                "projected_canonical_document": pin(canonical(original)),
                "complete_original_source_preserved": True,
                "complete_original_function_bodies_preserved": True}
        else:
            require(original["schema"] == "hepta.hia.program.v9", "paired original Core version differs")
            word_checked, word_proof = adapters["service_word64/project_word64_workspace.py"].project(
                checked, adapters["service_word64/project_word64_v1.py"])
            word_raw = self.core.render_assembly(word_checked).encode()
        require(self.core.assemble_program(word_raw).as_dict() == word_checked.as_dict(),
                "paired complete word projection round trip differs")
        fill = adapters["service_bulk/project_buffer_fill_range.py"]
        lowered, fill_proof = fill.project(word_checked)
        require(fill.restore(lowered, fill_proof).as_dict() == word_checked.as_dict(),
                "paired complete fill-to-word inverse differs")
        projected = (self.core.render_assembly(lowered).encode()
                     if fill_proof["operation_mapping"] else word_raw)
        require(0 < len(projected) <= 1 << 20
                and self.core.assemble_program(projected).as_dict() == lowered.as_dict(),
                "paired complete fill projection round trip or original byte bound differs")
        expected = {"schema": "hepta.runtime.current-service-projection.v2",
            "profile": "ordered-complete-word64-fill-range-workspace.v1",
            "stages": [{"name": "word64", "source": pin(source), "output": pin(word_raw), "proof": word_proof},
                       {"name": "fill_range", "source": pin(word_raw), "output": pin(projected), "proof": fill_proof}],
            "complete_original_document_inverse_exact": True,
            "all_original_function_effects_unchanged": True,
            "complete_final_lowered_module_budgets_checked_by_consumer": True,
            "native_projection_semantics_inherited": False,
            "original_source": pin(source), "projected_source": pin(projected),
            "source_identity": self.build.expected_hepta,
            "compiler_custody_sha256": self.descriptor["pin"]["sha256"],
            "direct_v9_machine_compilation": False,
            "lowering_adapters": {name: self.custody["adapters"][name] for name in adapters}}
        proof_raw = self.read_record(records["projection"])
        require(canonical(json.loads(proof_raw, object_pairs_hook=self.helper.unique)) == canonical(expected)
                and self.read(folder / "word64.hepta") == word_raw
                and self.read(folder / "projected.hepta") == projected
                and self.read(consumer / "input.hepta") == projected,
                "paired original source, complete projection proof or actual consumer input differs")
        tree.recheck()
        self.retained.append(tree)
        self.build._recheck()
        return {"schema": "hepta.runtime.paired-complete-source-projection-readback.v1",
            "original_source": pin(source), "word64_source": pin(word_raw),
            "projected_source": pin(projected), "consumer_input": pin(projected),
            "projection_receipt": pin(proof_raw), "complete_original_document_inverse_rechecked": True,
            "whole_original_source_inverse_exact": True, "consumer_input_byte_exact": True,
            "complete_physical_directory_retained": True, "new_native_calls": 0}

    def admit_cold_inner(self, manifest, image):
        """Read back the complete original invocation and preserve its contract.

        compile_stage publishes output[:core_u32]. Its original invocation does
        not promise an untouched A5 tail or retain the full workspace. Bind the
        complete retained output, child stdout, parent receipt and directory.
        """
        require, pin = self.helper.require, self.helper.identity
        record = manifest["producer_receipts"]["compilation"]
        receipt_path = Path(record["path"])
        folder = receipt_path.parent
        require(receipt_path.name == "module.receipt.json",
                "paired cold producer must be the original module receipt")
        tree = self.core.admission.EvidenceTree(folder, self.core.context.selection)
        document = lambda path: json.loads(self.read(path), object_pairs_hook=self.helper.unique)
        same = lambda left, right: current_api.encode(left) == current_api.encode(right)
        for key in ("source", "image"):
            value = manifest.get(key)
            require(type(value) is str and Path(value).name == value
                    and value not in ("", ".", ".."), "paired cold member path differs")
        require(manifest["image"] == "module.image.bin"
                and same(document(folder / "manifest.json"), manifest),
                "paired cold original manifest differs")
        source = self.read(folder / manifest["source"])
        actual_image = self.read(folder / manifest["image"])
        require(0 < len(source) <= 1 << 20 and type(image) is bytes
                and actual_image == image and 0 < len(image) <= 1 << 20
                and manifest["source_sha256"] == sha(source)
                and manifest["image_sha256"] == sha(image),
                "paired cold complete source or published image differs")
        compiler_record = self.custody["cold_compiler"]["image"]
        compiler = self.read_record(compiler_record)
        require(pin(compiler) == self.core.profile["compiler"],
                "paired cold compiler image differs from the admitted profile")
        runner_path = self.core.hepta / "tools/hia_selfhost_child.py"
        runner = self.read(runner_path)
        require(pin(runner) == {key: self.core.sources["tools/hia_selfhost_child.py"][key]
                               for key in ("bytes", "sha256")},
                "paired original child runner differs from the complete source")
        source_path, output_path = folder / "module.input.bin", folder / "module.output.bin"
        require(self.read(source_path) == source, "paired complete B3 input differs")
        request = document(folder / "module.request.json")
        require(same(request, {"format": "flat-x86-64", "image": compiler_record["path"],
                "image_sha256": sha(compiler), "source": str(source_path),
                "source_sha256": sha(source), "capacity": 1 << 20,
                "workspace_size": 1 << 20, "workspace_fill": 0, "output": str(output_path)}),
                "paired original B3 request or capacities differ")
        output = self.read(output_path)
        require(len(output) == 1 << 20 and output[:len(image)] == image,
                "paired full B3 output or published prefix differs")
        stdout_path, stderr_path = folder / "module.stdout.log", folder / "module.stderr.log"
        child = document(stdout_path)
        self.read(stderr_path)
        receipt = json.loads(self.read_record(record), object_pairs_hook=self.helper.unique)
        require(type(child) is dict and type(receipt) is dict
                and type(child.get("native_elapsed_ns")) is int and child["native_elapsed_ns"] >= 0
                and type(receipt.get("wall_elapsed_ns")) is int
                and receipt["wall_elapsed_ns"] >= child["native_elapsed_ns"],
                "paired original B3 timings differ")
        header = child.get("workspace_header")
        require(type(header) is dict
                and set(header) == {str(i) for i in
                    (0, 8, 16, 24, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 224, 248, 1024)}
                and all(type(value) is int and 0 <= value < 1 << 64 for value in header.values()),
                "paired original B3 workspace observation differs")
        expected_child = {"status": "returned", "result_u64": len(image), "abi_status": 0,
            "return_encoding": "zero-extended-u32", "core_u32": len(image),
            "source_sha256": sha(source), "image_sha256": sha(compiler),
            "output_sha256": sha(output), "source_unchanged": True,
            "output_unchanged": output == bytes([0xa5]) * (1 << 20),
            "workspace_header": header, "native_elapsed_ns": child["native_elapsed_ns"],
            "forbidden_compiler_modules_loaded": [],
            "loader_operations": "copy; sealed shared loader or RW-to-RX mmap; fixed ABI call",
            "limits": {"cpu_seconds": 10, "address_bytes": 256 << 20, "core_dumpable": False,
                       "stack_bytes": 8 << 20, "output_capacity": 1 << 20, "workspace_bytes": 1 << 20}}
        require(same(child, expected_child), "paired actual B3 child output or status differs")
        expected_receipt = {**expected_child, "case": "module", "input_sha256": sha(source),
            "input_bytes": len(source), "artifact_sha256": sha(compiler), "format": "flat-x86-64",
            "runner_sha256": sha(runner), "wall_elapsed_ns": receipt["wall_elapsed_ns"],
            "produced_image": str(folder / "module.image.bin"),
            "produced_bytes": len(image), "produced_sha256": sha(image)}
        require(same(receipt, expected_receipt), "paired original B3 parent receipt differs")
        route = document(folder / "ROUTE.json")
        require(type(route) is dict and route.get("producer_path") == "cold-b3",
                "paired original B3 route differs")
        expected_dependency = {**self.build.expected_hepta, "admission": self.descriptor["pin"],
            "compiler_custody_sha256": self.descriptor["pin"]["sha256"], "mode": current_api.CURRENT_MODE}
        require(same(document(folder / "build.json"), {"compiler_dependency": expected_dependency,
                "route": route, "producer_receipts": manifest["producer_receipts"],
                "target_executed": False, "whole_runtime_replaced": False}),
                "paired original B3 build or producer relation differs")
        tree.recheck()
        self.retained.append(tree)
        return {"schema": "hepta.runtime.paired-original-b3-readback.v1",
            "source": pin(source), "compiler": pin(compiler), "runner": pin(runner),
            "input": pin(source), "full_output": pin(output), "published_image": pin(image),
            "request": pin(self.read(folder / "module.request.json")),
            "stdout": pin(self.read(stdout_path)), "stderr": pin(self.read(stderr_path)),
            "receipt": pin(self.read_record(record)), "original_output_prefix_binding": True,
            "complete_physical_directory_retained": True, "new_native_calls": 0}

    def recheck(self):
        for item in self.retained:
            item.recheck()
        for path, raw in self.physical.items():
            self.helper.require(current_api.read(path) == raw, "paired physical custody changed")
        self.build._recheck()



def verify(root, build, images, members, public_build, *,
           helper, checked_member, profile_path, profile_raw):
    """Bind both freshly compiled inner roles to the selected outer image."""
    require = helper.require
    identity = helper.identity
    read = helper.read_regular
    service = public_build['embedded_hia_service']
    pair = service.get('paired_audit_intent', {})
    require(pair.get('schema') == 'hepta.runtime.current-paired-audit-inner-build.v1'
            and pair.get('fresh_compile_count') == 2
            and set(pair.get('roles', {})) == {'audit', 'registry'}
            and pair.get('outer_pair_required') is True
            and pair.get('paired_native_execution_qualified') is False,
            'both freshly compiled paired inner roles are required before pack')
    require(service['fresh_compile_count'] == 64 and service['reused_native_images'] == 0,
            'complete service must be freshly constructed before paired pack')
    profile = json.loads(profile_raw, object_pairs_hook=helper.unique)
    current = service['compiler_dependency']
    require(current['commit'] == profile['source_commit']
            and current['tree'] == profile['source_tree']
            and pair['hepta_source'] == {key: current[key] for key in ('commit', 'tree')}
            and service['source_compiler_relation']['source_identity'] == pair['hepta_source']
            and service['source_compiler_relation']['all_original_sources_from_compiler_commit'] is True,
            'paired inner compiler or complete service source identity differs')
    executable = Path(images['hia_service_image'])
    executable_raw = read(executable)
    require(identity(executable_raw) == service['executable'],
            'actual embedded current service image differs before paired pack')
    construction = executable.parent.parent
    gate = CompilerPair(build, service, profile, profile_raw, construction,
                        Path(public_build['service_cold_receipt']), helper)
    read = gate.read
    admission_raw = gate.raw
    require(read(executable) == executable_raw and read(profile_path) == profile_raw,
            'paired service or selected compiler profile changed')
    author_ref = pair['author_receipt']
    author_raw = read(Path(author_ref['path']))
    require(identity(author_raw) == {key: author_ref[key] for key in ('bytes', 'sha256')},
            'paired current inner author receipt changed')
    author = json.loads(author_raw, object_pairs_hook=helper.unique)
    require(author['runtime_source'] == pair['runtime_source']
            and author['hepta_source'] == pair['hepta_source']
            and author['role_count'] == 2
            and author['complete_original_author_inverse_exact'] is True
            and author['all_original_native_role_outputs_byte_exact'] is True,
            'paired original inner source relation differs before pack')
    git = ['/usr/bin/git', '--no-replace-objects', '-C', str(root)]
    runtime_source = {
        'commit': subprocess.check_output(git + ['rev-parse', 'HEAD'], timeout=30).decode().strip(),
        'tree': subprocess.check_output(git + ['rev-parse', 'HEAD^{tree}'], timeout=30).decode().strip()}
    require(runtime_source == pair['runtime_source'], 'paired runtime commit/tree differs before pack')
    source_paths = {role: Path(row['source_path']) for role, row in pair['roles'].items()}
    source_pins = helper.verify_paired_sources(root, source_paths)
    require(source_pins == pair['source_pins'], 'paired physical source tuple changed')
    inner = {}
    for role, row in pair['roles'].items():
        require(row == {**service['images']['bridge-' + role], 'source_path': str(source_paths[role])},
                'paired role is not the actual compiled bridge member: ' + role)
        source_raw = read(source_paths[role])
        manifest_path = Path(row['manifest'])
        manifest_raw = read(manifest_path)
        require(identity(manifest_raw) == row['manifest_pin'],
                'paired actual native manifest changed: ' + role)
        manifest = json.loads(manifest_raw, object_pairs_hook=helper.unique)
        for key in ('source', 'image'):
            name = Path(manifest[key])
            require(not name.is_absolute() and name.name == str(name) and name.name not in ('.', '..'),
                    'paired native member escaped its compile directory')
        compiled_source = read(manifest_path.parent / manifest['source'])
        image_raw = read(manifest_path.parent / manifest['image'])
        require(manifest['schema'] == 'hepta.runtime.native-module.v2'
                and manifest['abi'] == 'hepta.runtime.borrowed-bytes.linux-x86_64.v1'
                and manifest['target'] == 'linux-x86_64'
                and manifest['standalone'] is None and manifest['buffer_profile'] == 'history.v1'
                and compiled_source == source_raw
                and identity(source_raw) == helper.INNER_PINS[role] == row['source_pin']
                and manifest['source_sha256'] == sha(source_raw)
                and manifest['image_sha256'] == sha(image_raw)
                and identity(image_raw) == row['image']
                and manifest['compiler_commit'] == current['commit']
                and tuple(manifest[key] for key in current_api.CAPACITIES)
                    == current_api.BUFFER_PROFILES['history.v1'],
                'paired actual source/image/compiler binding differs: ' + role)
        producer = gate.admit_inner(manifest, image_raw)
        require({key: row[key] for key in ('compiler_custody', 'producer_path', 'producer_receipts')}
                == {key: manifest[key] for key in ('compiler_custody', 'producer_path', 'producer_receipts')},
                'paired role producer summaries differ: ' + role)
        inner[role] = {'source': row['source_pin'], 'image': row['image'],
                       'manifest': row['manifest_pin'], 'producer_admission': producer}
    bridge = service['composites']['bridge']
    bridge_raw = read(executable.parent / 'hia-mcp-job-bridge')
    require(identity(bridge_raw) == bridge['executable'],
            'actual composed inner bridge changed before pack')
    cursor = bridge['template']['bytes']
    for role in bridge['roles']:
        row = service['images']['bridge-' + role]
        piece = bridge_raw[cursor:cursor + row['image']['bytes']]
        require(identity(piece) == row['image'], 'actual bridge role extent differs: ' + role)
        cursor += len(piece)
    require(cursor == len(bridge_raw), 'actual complete bridge extent differs')
    composite = service['composites']['service']
    cursor = composite['template']['bytes']
    embedded_bridge = False
    for role in composite['roles']:
        expected = (service['composites'][role]['executable'] if role in ('bridge', 'audit')
                    else service['images']['service-' + role]['image'])
        piece = executable_raw[cursor:cursor + expected['bytes']]
        require(identity(piece) == expected, 'actual service role extent differs: ' + role)
        if role == 'bridge':
            require(piece == bridge_raw, 'paired bridge is not the embedded service bridge')
            embedded_bridge = True
        cursor += len(piece)
    require(embedded_bridge and cursor == len(executable_raw),
            'complete service embedding differs before paired pack')
    outer_rows = [row for row in members if row['name'] == 'jobs_audit']
    require(len(outer_rows) == 1 and outer_rows[0]['source'] == helper.OUTER_SOURCE,
            'selected public outer audit owner differs')
    outer_row, outer_image = checked_member(build, root, 'jobs_audit',
        'jobs_audit_inode_append_intent', 'history.v1', Path(outer_rows[0]['manifest']))
    require(outer_image == images['jobs_audit']
            and all(outer_rows[0][key] == value for key, value in outer_row.items())
            and outer_row['source_sha256'] == helper.OUTER_PIN['sha256'],
            'actual public outer audit image changed before pack')
    result = {'schema': 'hepta.runtime.paired-audit-before-pack.v2',
        'runtime_source': runtime_source, 'source_pins': source_pins,
        'inner_compiler_dependency': current, 'outer_compiler_dependency': build.identity,
        'all_three_use_current_compiler': True,
        'inner_compiler_custody': gate.descriptor,
        'outer_compiler_custody': gate.outer_descriptor,
        'inner_roles': inner, 'outer_manifest': outer_row['manifest_sha256'],
        'outer_image': {'bytes': outer_row['image_bytes'], 'sha256': outer_row['image_sha256']},
        'inner_author_receipt': identity(author_raw), 'current_compiler_admission': identity(admission_raw),
        'bridge_image': identity(bridge_raw), 'service_image': identity(executable_raw),
        'physical_sources_manifests_and_images_rechecked': True,
        'actual_bridge_roles_verified_inside_service': True,
        'paired_native_execution_qualified': False, 'production_activated': False}
    gate.recheck()
    return result
