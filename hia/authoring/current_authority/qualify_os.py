#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute all original loader and authority transport cases on current HIA.

The two complete test programs change only their literal admitted compiler
identity. All semantic assertions, original 120s suites, inner 20s exchanges,
15s supervisors, syscall fault cases and complete count checks remain exact.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_images as support
import qualify_packing as packing

HERE, REFERENCE, RETAINED = support.HERE, support.REFERENCE, packing.RETAINED
pin, read, put, require, encode, git = (getattr(support, k) for k in ("pin", "read", "put", "require", "encode", "git"))
OLD_COMMIT = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
PACK_REPORT = {"bytes": 65986, "sha256": "755ba47c4961b8773993a1c9f654c81c2dbc0c233a44e272a70528a2787072f3"}
SCOPE = {"candidate_images_qualified": False, "original_loader_transport_domain_executed": False,
         "original_cache_tests_executed": False, "clear_loop_qualified": False,
         "current_rust_replay_qualified": False, "public_route_qualified": False,
         "production_activated": False}


def author_identity(expected):
    root = Path(__file__).resolve().parents[2]
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected
            and not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
            "exact clean OS qualification author required")
    names = [HERE + "/" + n for n in ("README.md", "INPUTS.json", "qualify_images.py",
             "PACK_INPUTS.json", "qualify_packing.py", "OS_INPUTS.json", "qualify_os.py")]
    return root, {"commit": expected, "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip(),
                  "files": {n: support.git_file(root, expected, n) for n in names}}


def rebase_test(raw, current_commit):
    text = raw.decode()
    require(text.count(OLD_COMMIT) == 1 and len(current_commit) == 40,
            "original test compiler identity context differs")
    current = text.replace(OLD_COMMIT, current_commit, 1)
    require(current.count(current_commit) == 1 and current.replace(current_commit, OLD_COMMIT, 1) == text,
            "whole original test inverse differs")
    original_ast, current_ast = ast.parse(text), ast.parse(current)
    replaced = 0
    for node in ast.walk(current_ast):
        if isinstance(node, ast.Constant) and node.value == current_commit:
            node.value = OLD_COMMIT
            replaced += 1
    require(replaced == 1 and ast.dump(current_ast, include_attributes=False) ==
            ast.dump(original_ast, include_attributes=False), "original OS qualification program changed")
    return current.encode(), {"original": pin(raw), "current": pin(current.encode()),
        "literal_compiler_identity_replaced": 1, "whole_original_ast_inverse_exact": True,
        "all_semantic_assertions_and_refusals_unchanged": True,
        "original_inner_and_suite_deadlines_unchanged": True}


def execute(out, label, command, env):
    start, process = time.monotonic_ns(), None
    row = {"label": label, "command": command, "timeout_seconds": 120, "timed_out": False}
    try:
        with (out / (label + ".stdout")).open("xb") as stdout, (out / (label + ".stderr")).open("xb") as stderr:
            process = subprocess.Popen(command, cwd=out, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, start_new_session=True)
            row.update(pid=process.pid, pgid=process.pid, parent_pid=os.getpid())
            try:
                row["returncode"] = process.wait(timeout=120)
            except subprocess.TimeoutExpired:
                row["timed_out"] = True
                raise
    finally:
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            row["returncode"] = process.wait()
        row["elapsed_ns"] = time.monotonic_ns() - start
        for stream in ("stdout", "stderr"):
            path = out / (label + "." + stream)
            if path.exists():
                row[stream] = pin(read(path))
        put(out / (label + ".process.json"), row)
    require(row["returncode"] == 0 and not row["timed_out"], "original OS qualification failed: " + label)
    return row


def qualify(args):
    author, producer = author_identity(args.producer_commit)
    root, prior, output = args.runtime.resolve(strict=True), args.packing.resolve(strict=True), args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(), "fresh OS qualification output required")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-authority-os-candidate.v1", "status": "INCOMPLETE",
              "scope": dict(SCOPE), "qualification_author": producer}
    try:
        inputs = json.loads(read(author / HERE / "OS_INPUTS.json"))
        require(inputs["schema"] == "hepta.runtime.current-authority-os-inputs.v1", "OS source input contract differs")
        captured = {}
        for name, expected in inputs["files"].items():
            require(support.git_file(root, args.expected_runtime_commit, name) == expected,
                    "complete original OS input differs: " + name)
            captured[name] = read(root / name)
        prior_raw = read(prior / "QUALIFICATION.json")
        require(pin(prior_raw) == PACK_REPORT, "independent actual native packing qualification differs")
        qualified = json.loads(prior_raw)
        require(qualified["status"] == "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS"
                and qualified["runtime_source"] == {"commit": args.expected_runtime_commit, "tree": args.expected_runtime_tree}
                and qualified["qualification_author"]["commit"] == "b7e5157ca204019e5f0803b2db49c137ba4616b4",
                "prior native packing belongs to another actual source tuple")
        sys.path.insert(0, str(root / "scripts"))
        from public_current_member_compiler import CurrentPublicCompiler, project_manifest
        compiler = CurrentPublicCompiler(root, args.hepta, args.cold, output / "compiler",
            expected_runtime_commit=args.expected_runtime_commit, expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit, expected_hepta_tree=args.expected_hepta_tree,
            compiler_profile=args.compiler_profile)
        require(compiler.identity == qualified["compiler"] and pin(read(compiler.compiler)) == qualified["compiler_image"],
                "actual current cold compiler differs from the qualified native packing")
        profile = json.loads(read(prior / "candidate-profile.json"))
        provenance = json.loads(read(prior / "candidate-provenance.json"))
        frame, executable = read(prior / "pack/full-input.bin"), read(prior / "native-authority.elf")
        require(pin(frame) == qualified["frame"] and pin(executable) == qualified["executable"],
                "actual retained frame or full executable differs")
        layout = support.module("_os_original_authority_layout", root / REFERENCE / "scripts/hia_native_authority_layout.py",
                                captured[REFERENCE + "/scripts/hia_native_authority_layout.py"])
        require(layout.validate_authority_layout(executable, frame, profile, provenance) == qualified["exact_original_layout"],
                "actual complete embedded native layout changed")
        records = list(qualified["members"].items())
        require(len(records) == 9, "complete packed native member inventory differs")
        physical = {str(prior / "QUALIFICATION.json"): prior_raw,
                    str(prior / "native-authority.elf"): executable,
                    str(prior / "pack/full-input.bin"): frame,
                    str(prior / "candidate-profile.json"): read(prior / "candidate-profile.json"),
                    str(prior / "candidate-provenance.json"): read(prior / "candidate-provenance.json")}
        for i, member in enumerate(profile["members"]):
            found = [(path, row) for path, row in records if row["source"]["sha256"] == member["source_sha256"]]
            require(len(found) == 1, "packed native source record missing or ambiguous")
            path, row = Path(found[0][0]), found[0][1]
            require(path.is_relative_to(prior) and row["runtime_source"] == compiler.runtime_tuple
                    and row["compiler_dependency"] == compiler.identity, "packed native record tuple differs")
            original = Path(row["original_native_manifest"]["path"])
            require(original.is_relative_to(prior), "original manifest escaped the qualified artifact")
            data, original_data = read(path), read(original)
            metadata, old_metadata = json.loads(data), json.loads(original_data)
            source_path, image_path = path.parent / metadata["source"], path.parent / metadata["image"]
            require(pin(data) == {k: row["public_manifest"][k] for k in ("bytes", "sha256")}
                    and pin(original_data) == {k: row["original_native_manifest"][k] for k in ("bytes", "sha256")}
                    and metadata == project_manifest(old_metadata, row["buffer_profile"])
                    and read(source_path) == captured[member["source"]]
                    and pin(read(image_path)) == row["image"] == {"bytes": member["image_bytes"], "sha256": member["image_sha256"]}
                    and pin(read(path.parent / "build.json")) == row["original_build_receipt"],
                    "actual native compile source/image/receipt relation changed")
            for p in (path, original, source_path, image_path, path.parent / "build.json"):
                physical[str(p)] = read(p)
        view = output / "source-view"
        test_names = ("test_authority_loader_kernel.py", "test_authority_transport.py", "authority_loader_supervisor.py",
                      "authority_backend_supervisor.py", "authority_native_harness.py", "authority_wire_vectors.json.gz",
                      "authority_loader_probe_packer.hepta")
        relations = {}
        for name in test_names:
            raw = captured[RETAINED + "/tests/hia_native/" + name]
            if name.startswith("test_"):
                raw, relations[name] = rebase_test(raw, compiler.identity["commit"])
            put(view / "tests/hia_native" / name, raw)
        put(view / "scripts/hia_native_loader.py", captured["scripts/hia_native_loader.py"])
        for member in profile["members"]:
            put(view / member["source"], captured[member["source"]])
        put(view / "native/authority_profile.json", profile)
        put(view / "native/authority_packer_provenance.json", provenance)
        graph_folder = output / "authority"
        put(graph_folder / "native-authority.elf", executable)
        (graph_folder / "native-authority.elf").chmod(0o500)
        graph = graph_folder / "manifest.json"
        put(graph, {"compiler_commit": compiler.identity["commit"], "compiler_sha256": compiler.compiler_sha256,
            "executable": "native-authority.elf", "executable_sha256": pin(executable)["sha256"],
            "members": [{k: row[k] for k in ("source_sha256", "image_sha256")} for row in profile["members"]],
            "profile": profile["members"], "candidate_only": True, "packing_qualification": PACK_REPORT})
        policy = compiler.compile("current-authority-loader-probe-policy", root / "native/authority_loader.hepta")
        policy_metadata = json.loads(read(policy))
        policy_image = read(policy.parent / policy_metadata["image"])
        probe_source = view / "tests/hia_native/authority_loader_probe_packer.hepta"
        pack_manifest, _, probe_record = packing.independent_compile(compiler, probe_source)
        pack_metadata = json.loads(read(pack_manifest))
        pack_image_path = pack_manifest.parent / pack_metadata["image"]
        probe_folder = output / "loader-probe"
        probe_folder.mkdir(mode=0o700)
        probe_frame = b"HIALODP1" + struct.pack("<Q", len(policy_image)) + policy_image
        from tools.qualify_hia_selfhost import invoke
        receipt, full_output = invoke(probe_folder, "pack", pack_image_path, probe_frame)
        count = receipt.get("core_u32")
        require(type(count) is int and 0 < count <= min(1 << 20, len(full_output)), "original native probe pack did not return")
        probe_binary = full_output[:count]
        native_namespace = {"hashlib": hashlib, "struct": struct}
        verifier_functions = packing.original_functions(captured[RETAINED + "/scripts/hia_native_entropy_qualification.py"],
                              ("digest", "native_receipt", "inspect_elf"), native_namespace)
        native_namespace["native_receipt"](receipt, image=read(pack_image_path), source=probe_frame,
                                            output=full_output, produced=probe_binary)
        inspection = native_namespace["inspect_elf"](probe_binary)
        put(probe_folder / "authority-loader-probe.elf", probe_binary)
        (probe_folder / "authority-loader-probe.elf").chmod(0o500)
        probe = probe_folder / "manifest.json"
        put(probe, {"schema": "hepta.runtime.authority-loader-probe.v1", "target": "linux-x86_64",
            "compiler_commit": compiler.identity["commit"], "compiler_sha256": compiler.compiler_sha256,
            "executable": "authority-loader-probe.elf", "executable_sha256": pin(probe_binary)["sha256"],
            "policy_source_sha256": pin(captured["native/authority_loader.hepta"])["sha256"],
            "policy_image_sha256": pin(policy_image)["sha256"], "packer_source_sha256": pin(read(probe_source))["sha256"],
            "packer_image_sha256": pin(read(pack_image_path))["sha256"], "pack_receipt": receipt, "inspection": inspection,
            "qualification_fixture": True, "publishes_owned_fixture_bytes": True, "production_activated": False})
        snapshots = {str(p): read(p) for p in view.rglob("*") if p.is_file()}
        snapshots.update({str(p): read(p) for p in (probe, graph, probe_folder / "authority-loader-probe.elf", graph_folder / "native-authority.elf")})
        def recheck():
            compiler._recheck()
            require(author_identity(args.producer_commit)[1] == producer
                    and all(read(root / n) == raw for n, raw in captured.items())
                    and all(read(Path(n)) == raw for n, raw in {**physical, **snapshots}.items()),
                    "original input, current producer, physical candidate or actual source view changed")
        env = {k: v for k, v in os.environ.items() if not k.startswith("HIA_AUTHORITY_REFERENCE_")}
        env.update(HIA_AUTHORITY_PROBE_MANIFEST=str(probe), HIA_AUTHORITY_ELF_MANIFEST=str(graph),
            HIA_AUTHORITY_KERNEL_CORPUS_DIR=str(output / "kernel"), HIA_AUTHORITY_TRANSPORT_CORPUS_DIR=str(output / "transport"),
            PYTHONDONTWRITEBYTECODE="1")
        processes = []
        for label, name in (("loader", "test_authority_loader_kernel.py"), ("transport", "test_authority_transport.py")):
            recheck()
            processes.append(execute(output, label, [sys.executable, "-I", "-B", str(view / "tests/hia_native" / name)], env))
            recheck()
        results = {"loader": json.loads(read(output / "kernel/kernel-report.json")),
                   "transport": json.loads(read(output / "transport/transport-report.json"))}
        for label, count in (("loader", 5), ("transport", 6)):
            row = results[label]
            require(row["status"] == "PASS" and row["tests_run"] == row["expected_tests"] == count
                    and row["counts_match"] is True and row["counts"] == row["expected_counts"]
                    and all(row[k] == 0 for k in ("failures", "errors", "skipped", "expected_failures", "unexpected_successes")),
                    "complete original OS test domain did not pass: " + label)
        recheck()
        report["scope"]["original_loader_transport_domain_executed"] = True
        report.update(status="CURRENT_NATIVE_ORIGINAL_OS_11_GROUPS_PASS", runtime_source=compiler.runtime_tuple,
            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, original_inputs=inputs,
            admitted_packing=PACK_REPORT, native_packing_layout=qualified["exact_original_layout"],
            original_test_relations=relations, source_view={n: pin(raw) for n, raw in snapshots.items()},
            actual_probe={"policy": compiler.manifests[str(policy)], "packer": probe_record,
                "executable": pin(probe_binary), "native_pack_receipt": receipt, "inspection": inspection,
                "original_verifier_function_sources": verifier_functions}, processes=processes, results=results)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        put(output / "QUALIFICATION.json", report)


if __name__ == "__main__":
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "packing", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--producer-commit", required=True)
    parser.add_argument("--compiler-profile", required=True)
    result = qualify(parser.parse_args())
    print(json.dumps({"status": result["status"], "scope": result["scope"]}), flush=True)
