#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build a separate public observation graph through the original HIA packers.

The original 332-image product is first reproduced byte for byte. Its complete
source contract, physical images and fixed pack argument block are retained.
The service compiler is admitted in a separate interpreter; the d3 interpreter
executes the original ELF linker and image packer with their original budgets.
Construction is not a public-call, SSH, cancellation or whole-runtime gate.
"""
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import traceback

P = "authoring/public_process_v1/"
T = "tests/hia_native/public_process_observation/"
ORIGINAL_BUILDER = dict(bytes=51263, sha256="09215d3d09f151f5161cc4aa3cb00b367c8dd0c950dd5c8f13e310d087297987")


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
    return raw


def within(root, name):
    path = Path(name)
    if not path.is_absolute():
        path = root / path
    path = path.absolute()
    if not path.is_relative_to(root) or path.resolve(strict=True) != path:
        raise ValueError("Artifact escaped its construction root: " + str(path))
    return path


class Guard:
    """Full-byte readback without retaining hundreds of MB of image contents."""
    def __init__(self):
        self.items = {}

    def capture(self, path, expected=None):
        path = Path(path).absolute()
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or path.resolve(strict=True) != path:
            raise ValueError("Input is not a regular physical file: " + str(path))
        raw = path.read_bytes()
        after = path.lstat()
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
                           s.st_mtime_ns, s.st_ctime_ns)
        if stamp(before) != stamp(after) or len(raw) != after.st_size:
            raise ValueError("Input changed during complete read: " + str(path))
        identity = pin(raw)
        if expected is not None and identity != {k: expected[k] for k in ("bytes", "sha256")}:
            raise ValueError("Input bytes differ: " + str(path))
        entry = dict(**identity, metadata=list(stamp(after)))
        if str(path) in self.items and self.items[str(path)] != entry:
            raise ValueError("Input changed: " + str(path))
        self.items[str(path)] = entry
        return raw

    def recheck(self):
        for name in tuple(self.items):
            self.capture(Path(name))

    def tree(self, root):
        names = []
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                raise ValueError("Artifact tree contains symlink: " + str(path))
            if path.is_file():
                self.capture(path)
                names.append(str(path.relative_to(root)))
            elif not path.is_dir():
                raise ValueError("Artifact tree contains special file: " + str(path))
        return names


def load(path, name, guard):
    raw = guard.capture(path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    guard.capture(path)
    return module


def pack_arguments(public, source, images):
    """Execute the complete, pinned original argument block and call keywords."""
    if pin(source) != ORIGINAL_BUILDER:
        raise ValueError("Complete original public build source differs")
    tree = ast.parse(source)
    functions = [x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == "build_runtime_mcp"]
    if len(functions) != 1:
        raise ValueError("Original public builder function is not unique")
    body = functions[0].body
    starts = [i for i, x in enumerate(body) if isinstance(x, ast.Assign)
              and len(x.targets) == 1 and isinstance(x.targets[0], ast.Name)
              and x.targets[0].id == "configuration"]
    ends = [i for i, x in enumerate(body) if isinstance(x, ast.Assign)
            and isinstance(x.value, ast.Call) and isinstance(x.value.func, ast.Name)
            and x.value.func.id == "pack"]
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ValueError("Original pack argument block is not unique")
    selected = body[starts[0]:ends[0]]
    scope = dict(vars(public), images=images)
    exec(compile(ast.Module(body=selected, type_ignores=[]), public.__file__, "exec"), scope)
    call = body[ends[0]].value
    expected_names = ("create_images", "body_images", "authority_images", "batch_images", "extract_images")
    if tuple(x.arg for x in call.keywords) != expected_names:
        raise ValueError("Original private table keyword set/order differs")
    keywords = {x.arg: eval(compile(ast.Expression(x.value), public.__file__, "eval"), scope)
                for x in call.keywords}
    text = "\n".join(ast.get_source_segment(source.decode(), x) for x in selected).encode()
    proof = dict(original_builder=ORIGINAL_BUILDER, complete_argument_block=pin(text),
        complete_argument_block_text=text.decode(), original_pack_call=ast.get_source_segment(source.decode(), body[ends[0]]),
        selected_original_ast_without_rewrite=True, keyword_order=list(expected_names))
    return {name: scope[name] for name in ("configuration", "extra", "view_images", "physical")}, keywords, proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "baseline-source", "baseline-build", "hepta", "service-hepta",
                 "service-cold", "bootstrap", "private-build", "audit-build", "configuration-build",
                 "configuration-qualification", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in vars(args):
        if name != "output":
            setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir()
    guard, commands, started = Guard(), [], time.monotonic()
    result = dict(schema="hepta.runtime.observation-public-construction.v4", status="FAIL",
        actual_ci=False, actual_ssh_qualified=False, public_route_qualified=False,
        whole_runtime_qualified=False, old_path_removed=False, semantic_qualification="NOT_RUN")

    def execute(out, label, command, timeout):
        executable = shutil.which(command[0]) if not Path(command[0]).is_absolute() else command[0]
        if not executable:
            raise ValueError("Required executable is absent: " + command[0])
        executable = Path(executable).resolve(strict=True)
        executable_pin = pin(guard.capture(executable))
        before, code, timed = time.monotonic(), None, False
        with (out / (label + ".stdout")).open("xb") as stdout, (out / (label + ".stderr")).open("xb") as stderr:
            try:
                code = subprocess.run(command, cwd=args.runtime, stdout=stdout, stderr=stderr, timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                timed = True
        row = dict(name=label, command=command, cwd=str(args.runtime), timeout_seconds=timeout,
            elapsed_seconds=time.monotonic()-before, exit_code=code, timed_out=timed,
            selected_executable=str(executable), selected_executable_identity=executable_pin,
            stdout=pin(guard.capture(out / (label + ".stdout"))),
            stderr=pin(guard.capture(out / (label + ".stderr"))))
        current = shutil.which(command[0]) if not Path(command[0]).is_absolute() else command[0]
        if current is None or Path(current).resolve(strict=True) != executable:
            raise ValueError("Executable lookup changed: " + command[0])
        guard.capture(executable)
        write(out / (label + ".process.json"), row)
        guard.capture(out / (label + ".process.json"))
        commands.append(row)
        print(json.dumps(dict(command=label, exit_code=code, timed_out=timed)), flush=True)
        if code != 0 or timed:
            raise RuntimeError(label + " failed; complete outputs retained")
        return row

    try:
        if not sys.flags.isolated or not sys.dont_write_bytecode:
            raise ValueError("Use the normal isolated, non-bytecode interpreter")
        guard.capture(Path(sys.executable).resolve(strict=True))
        if guard.capture(Path(__file__)) != guard.capture(args.runtime / (T + Path(__file__).name)):
            raise ValueError("Build driver differs from the selected source")
        # This interpreter remains d3-only. The cold-qualified 6056 admission
        # runs through the original service compiler in a distinct child.
        reader = args.runtime / (T + "read_observation_process_images.py")
        guard.capture(reader)
        admission_out = args.output / "service-readback"
        execute(args.output, "service-readback", [sys.executable, "-I", "-B", str(reader),
            "--runtime", str(args.runtime), "--hepta", str(args.service_hepta),
            "--cold", str(args.service_cold), "--images", str(args.private_build),
            "--audit", str(args.audit_build), "--configuration", str(args.configuration_build),
            "--configuration-qualification", str(args.configuration_qualification), "--output", str(admission_out)], 300)
        admitted = json.loads(guard.capture(admission_out / "RESULT.json"))
        if (admitted["schema"] != "hepta.runtime.observation-process-images-readback.v4"
            or admitted["status"] != "PASS" or not admitted["all_inputs_terminal_reread"]):
            raise ValueError("Full service compiler/image readback did not pass")
        for name, expected in admitted["qualification_inputs"].items():
            guard.capture(Path(name), expected)
        private = {name: Path(row["image"]) for name, row in admitted["components"].items()}
        for name, path in private.items():
            guard.capture(path, admitted["components"][name]["identity"])
        if (len(private) != 58 or len(admitted["process_slots"]) != 82
            or admitted["configuration_replacement"] != "validation"):
            raise ValueError("Fixed observation table differs")

        sys.path.insert(0, str(args.runtime / "scripts"))
        public = load(args.runtime / "scripts/public_nine_build.py", "public_nine_build", guard)
        old_source = guard.capture(args.baseline_source / "scripts/public_nine_build.py", ORIGINAL_BUILDER)
        if guard.capture(args.runtime / "scripts/public_nine_build.py") != old_source:
            raise ValueError("The original public builder was modified")
        baseline_build = json.loads(guard.capture(args.baseline_build / "BUILD.json"))
        if (baseline_build["status"] != "NATIVE_BUILD_PASS" or baseline_build["fresh_member_compiles"] != 158
            or baseline_build["checked_reused_members"] != 0 or baseline_build["physical_images"] != 164
            or baseline_build["runtime_hia_images"] != 332):
            raise ValueError("The original ordinary public build identity differs")
        old_manifest_path = within(args.baseline_build, baseline_build["manifest"])
        old_manifest_raw = guard.capture(old_manifest_path)
        if pin(old_manifest_raw)["sha256"] != baseline_build["manifest_sha256"]:
            raise ValueError("Original build/manifest binding differs")
        old_manifest = json.loads(old_manifest_raw)
        if (old_manifest["status"] != "PASS" or old_manifest["schema"] != "hepta.runtime.public-task-batch-extract-build.v1"
            or old_manifest["physical_images"] != 164 or old_manifest["runtime_hia_images"] != 332
            or old_manifest["private_slots"] != 135 or old_manifest["private_instance_fixture"]
            or old_manifest["private_task_pump_fixture"] or len(old_manifest["members"]) != 158):
            raise ValueError("Original physical public graph differs")
        old_binding = public.source_check(args.baseline_source)
        current_binding = public.source_check(args.runtime)
        if old_binding != old_manifest["source_binding"] or current_binding != old_binding:
            raise ValueError("The complete original public source contract differs")
        for name, expected in old_binding["files"].items():
            guard.capture(args.baseline_source / name, expected)
            guard.capture(args.runtime / name, expected)
        old_folder = old_manifest_path.parent
        original_assembly = guard.capture(old_folder / "combined.S")
        if (pin(original_assembly)["sha256"] != old_manifest["assembled_source_sha256"]
            or public.adapter_source(args.runtime).encode() != original_assembly):
            raise ValueError("Whole original public prefix regeneration differs")
        old_object = guard.capture(old_folder / "bridge.o")
        if pin(old_object)["sha256"] != old_manifest["object_sha256"]:
            raise ValueError("Original assembled object differs")
        original_elf_path = within(old_folder, old_manifest["elf"])
        original_elf = guard.capture(original_elf_path,
            dict(bytes=old_manifest["elf_bytes"], sha256=old_manifest["elf_sha256"]))
        if pin(original_elf) != dict(bytes=baseline_build["elf_bytes"], sha256=baseline_build["elf_sha256"]):
            raise ValueError("Original binary/outer build binding differs")
        names, paths = old_manifest["physical_image_members"], old_manifest["pack"]["image_sources"]
        if len(names) != 164 or len(paths) != 164 or len(set(names)) != 164 or len(set(paths)) != 164:
            raise ValueError("Original physical image table is not bijective")
        images = {name: within(args.baseline_build, path) for name, path in zip(names, paths, strict=True)}
        for image in images.values():
            guard.capture(image)
        original_arguments, original_keywords, argument_proof = pack_arguments(public, old_source, images)
        if list(original_arguments["physical"]) != list(images.values()):
            raise ValueError("Reconstructed original physical image order differs")
        if (list(public.EXTRA) != old_manifest["extra_table"] or list(public.FENCE) != old_manifest["fence_table"]
            or list(public.CONFIG) != old_manifest["config_table"] or list(public.VIEW) != old_manifest["view_table"]):
            raise ValueError("Original complete fixed table constants differ")

        bootstrap_names = guard.tree(args.bootstrap)
        def native_at(name):
            root = args.output / name
            root.mkdir()
            target = root / "bootstrap"
            shutil.copytree(args.bootstrap, target, symlinks=False)
            if guard.tree(target) != bootstrap_names:
                raise ValueError("Copied bootstrap artifact set differs")
            for relative in bootstrap_names:
                if guard.capture(target / relative) != guard.capture(args.bootstrap / relative):
                    raise ValueError("Copied development compiler byte differs")
            native = public.NativeBuild(args.hepta, root)
            native.bootstrap()
            return native

        replay_native = native_at("baseline-replay-native")
        if (old_manifest["compiler_commit"] != replay_native.identity["commit"]
            or old_manifest["compiler_image_sha256"] != replay_native.compiler_sha256):
            raise ValueError("Original d3 compiler identity differs")
        member_rows = {row["name"]: row for row in old_manifest["members"]}
        if set(member_rows) != {n for n, _, _ in public.MEMBERS}:
            raise ValueError("Original member set differs")
        for name, source, profile in public.MEMBERS:
            previous = member_rows[name]
            manifest = within(args.baseline_build, previous["manifest"])
            metadata = json.loads(guard.capture(manifest))
            guard.capture(within(manifest.parent, metadata["source"]))
            guard.capture(within(manifest.parent, metadata["image"]))
            row, image = public.checked_member(replay_native, args.baseline_source, name, source, profile, manifest)
            if not previous["fresh_compile"] or any(previous[k] != v for k, v in row.items()):
                raise ValueError("Original freshly compiled member differs: " + name)
        replay = args.output / "baseline-replay"
        replay.mkdir()
        (replay / "bridge.o").write_bytes(old_object)
        guard.capture(replay / "bridge.o")
        replay_elf, replay_link, replay_pack, _ = public.pack(replay, replay_native,
            original_arguments["physical"], original_arguments["configuration"], original_arguments["extra"],
            original_arguments["view_images"], public.VIEW, execute, args.runtime, **original_keywords)
        if replay_elf != original_elf:
            raise ValueError("Actual original HIA link/pack replay differs byte for byte")
        (replay / "runtime-mcp.elf").write_bytes(replay_elf)
        guard.tree(replay)
        replay_native._recheck()
        print(json.dumps(dict(original_public_replay="BYTE_EXACT", **pin(replay_elf))), flush=True)
        del original_elf, replay_elf

        native_projection = load(args.runtime / (P + "observation_public_native_projection.py"), "observation_public_native_projection", guard)
        append_projection = load(args.runtime / (P + "observation_audit_metadata_native_projection.py"), "observation_audit_metadata_native_projection", guard)
        namespace = load(args.runtime / (P + "observation_append_native_namespace.py"), "observation_append_native_namespace", guard)
        link_author = load(args.runtime / (P + "author_observation_process_link.py"), "author_observation_process_link", guard)
        factory_projection = load(args.runtime / (P + "author_observation_legacy_process.py"), "author_observation_legacy_process", guard)
        integration = load(args.runtime / (P + "author_observation_integration.py"), "author_observation_integration", guard)
        pack_projection = load(args.runtime / (P + "observation_public_pack_projection.py"), "observation_public_pack_projection", guard)
        carrier, carrier_proof = native_projection.derive(guard.capture(args.runtime / (P + "public_registry_carrier.S")))
        original_append = guard.capture(Path(admitted["audit_assembly"]), admitted["audit_assembly_identity"])
        append, append_proof = append_projection.derive_combined(original_append,
            guard.capture(args.runtime / (P + "observation_audit_metadata_bridge.S")))
        parts, link_proof = link_author.derive(namespace, append,
            guard.capture(args.runtime / (P + "observation_audit_worker_native_bridge.S")),
            guard.capture(args.runtime / "asm/jobs_audit_pump.S"),
            guard.capture(args.runtime / "asm/jobs_audit_canonical.S"),
            {name: guard.capture(args.runtime / (P + name)) for name in link_author.PARTS},
            guard.capture(args.runtime / "src/mcp/hia_tool_catalog.json"), factory_projection)
        assembly, integration_proof = integration.derive(original_assembly,
            guard.capture(args.runtime / "scripts/runtime_mcp_task_health.S"), carrier, parts)
        packed_source, pack_proof = pack_projection.derive(guard.capture(args.runtime / "scripts/text_editor_create_private_pack.py"))
        output = args.output / "public-observation"
        output.mkdir()
        (output / "combined.S").write_bytes(assembly)
        (output / "observation_public_pack.py").write_bytes(packed_source)
        projections = dict(carrier=carrier_proof, append=append_proof, parts=link_proof,
            integration=integration_proof, pack=pack_proof, original_pack_arguments=argument_proof)
        write(output / "PROJECTIONS.json", projections)
        guard.capture(output / "combined.S")
        guard.capture(output / "PROJECTIONS.json")
        derived_pack = load(output / "observation_public_pack.py", "observation_public_pack", guard)
        execute(output, "assemble", ["as", "--64", "-o", str(output / "bridge.o"), str(output / "combined.S")], 60)
        guard.capture(output / "bridge.o")
        new_native = native_at("observation-native")
        # The original argument block remains exact. The separately qualified
        # current operator-cwd validation and frontend are explicit replacements.
        new_images = dict(images)
        frontend_name = public.EXTRA[18]
        if frontend_name != "mcp":
            raise ValueError("The original public frontend binding differs")
        new_images[frontend_name] = private["frontend"]
        new_images["validation"] = private["configuration_validation"]
        new_arguments, new_keywords, new_argument_proof = pack_arguments(public, old_source, new_images)
        if new_argument_proof != argument_proof:
            raise ValueError("Original pack argument source changed")
        extra = dict(new_arguments["extra"])
        if any(slot in extra for slot in (135, 136)):
            raise ValueError("The new request pair collides with an original slot")
        extra[135] = private["gateway"]
        physical = dict(new_arguments["physical"])
        fences = [new_images[name] for name in public.FENCE]
        if list(physical)[-5:] != fences:
            raise ValueError("Original fence signal range differs")
        tail = [(path, physical.pop(path)) for path in fences]
        for name, image in private.items():
            physical.setdefault(image, []).append("observation_" + name)
        for image, labels in tail:
            if image in physical:
                raise ValueError("Private image aliases an original fence")
            physical[image] = labels
        observation_images = [private[name] for name in admitted["process_slots"]]
        elf, link, packed, _ = derived_pack.pack(output, new_native, physical,
            new_arguments["configuration"], extra, new_arguments["view_images"], public.VIEW,
            execute, args.runtime, **new_keywords, observation_images=observation_images)
        binary = output / "runtime-mcp-observation.elf"
        binary.write_bytes(elf)
        binary.chmod(0o500)
        execute(output, "readelf", ["readelf", "-lW", str(binary)], 30)
        headers = guard.capture(output / "readelf.stdout")
        if b"INTERP" in headers or b"RWE" in headers or b"GNU_STACK" not in headers:
            raise ValueError("Derived public ELF permissions differ")
        guard.tree(output)
        for native in (replay_native, new_native):
            native._recheck()
            guard.tree(native.root)
        if public.source_check(args.baseline_source) != old_binding or public.source_check(args.runtime) != old_binding:
            raise ValueError("Original source closure changed during derived construction")
        loaded = {}
        for name, module in tuple(sys.modules.items()):
            filename = getattr(module, "__file__", None)
            if not filename:
                continue
            path = Path(filename).resolve()
            if path.is_relative_to(args.runtime) or path.is_relative_to(args.hepta):
                loaded[name] = dict(path=str(path), **pin(guard.capture(path)))
        guard.recheck()
        result.update(status="PASS", binary=str(binary), binary_identity=pin(elf),
            original_build=str(args.baseline_build), original_build_identity=pin(guard.capture(args.baseline_build / "BUILD.json")),
            original_manifest=str(old_manifest_path), original_manifest_identity=pin(old_manifest_raw),
            original_full_public_replay_byte_exact=True, original_replay_link=replay_link,
            original_replay_pack=replay_pack, original_fresh_member_count=158,
            original_public_runtime_hia_images=332, original_public_physical_images=164,
            physical_images=len(physical), original_graph_replaced_members=["mcp", "validation"],
            retained_members_and_pack_arguments_unchanged=True,
            configuration_replacement_qualification=admitted["configuration_qualification"],
            private_compiled_images=len(private), process_image_entries=82,
            compiler_identity=replay_native.identity, compiler_image_sha256=replay_native.compiler_sha256,
            service_image_readback=str(admission_out / "RESULT.json"),
            service_image_readback_identity=pin(guard.capture(admission_out / "RESULT.json")),
            process_slots=admitted["process_slots"], process_images={n: dict(path=str(p), **pin(guard.capture(p))) for n, p in private.items()},
            old_source_binding=old_binding, prefix_identity=pin(assembly),
            fixed_global_slots=[135, 136], fixed_public_selectors=[42, 43],
            linked_private_parts=link_proof["output_parts"], projections=pin(guard.capture(output / "PROJECTIONS.json")),
            link=link, pack=packed, complete_original_pack_argument_ast=argument_proof,
            actual_loaded_source_modules=loaded, commands=commands,
            qualification_inputs=guard.items, all_inputs_terminal_reread=True)
        write(output / "manifest.json", result)
    except BaseException:
        result.update(traceback=traceback.format_exc(), commands=commands,
                      qualification_inputs=guard.items, all_inputs_terminal_reread=False)
        raise
    finally:
        result["elapsed_seconds"] = time.monotonic()-started
        write(args.output / "RESULT.json", result)
        print(json.dumps(dict(status=result["status"], elapsed_seconds=result["elapsed_seconds"],
                              public_route_qualified=False)), flush=True)


if __name__ == "__main__":
    main()
