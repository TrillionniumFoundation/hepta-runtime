#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the unchanged historical Rust oracle against fully admitted current HIA.

The complete original 243-row replay, fresh locked build, registry custody and
300/60-second Rust limits remain unchanged. This is an explicit successor to
the old single-B3 admission, not a qualification of current Rust middleware.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import traceback
import types

HERE = "authoring/current_authority_g3"
ORIGINAL = "authoring/current_authority_reference"
ORIGINAL_PIN = {"bytes": 26614, "sha256": "49d68c096fda8ce8d7aff4050f2fd65ade9104c009f30e1ba3697192865b8cdc"}
INPUT_PIN = {"bytes": 8827, "sha256": "4906ab51eca4be5d009c8e5fb84b42dcb8ad12eaec99acf5344ad98866ef9070"}
IO_PIN = {"bytes": 13448, "sha256": "fdf15bed67c821e94b586c9fbabb0b5ad59dee814e1de44b417acc8dfe8206b2"}
RUNTIME = {"commit": "f5cf6fafabdd3355f4145bb950c7a80f2ac85ebc", "tree": "7f32f8bbd94cbdfe173f1a6b8d1b1abcb51e8559"}
CURRENT_MAIN = {"bytes": 13019, "sha256": "e9a8954e641a8f126d385b7bc62d06a21a7b6a727fb7db6dfe1be0a9dccfad8a",
                "git_blob": "3425f304916dd268a2cef0ec126b3826cfffacd6", "mode": "100644"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def input_git_blob(support, root, commit, name, expected):
    """Bind the file relative to the selected HIA Git working directory.

    The Runtime is now a subdirectory of the enclosing repository. ls-tree's
    literal path is relative to that actual working directory; HEAD:name is
    always relative to the repository root and could select a different file.
    The retained complete source reader also checks bytes and physical mode.
    """
    actual = support.git_file(root, commit, name)
    require(actual == expected, "complete reference Git member changed: " + name)
    return actual["git_blob"]


def input_profile(raw):
    require(pin(raw) == INPUT_PIN, "complete original reference input table differs")
    original = json.loads(raw)
    require(len(original["files"]) == 29 and original["schema"] == "hepta.runtime.current-authority-reference-inputs.v1",
            "complete original reference input domain differs")
    current = copy.deepcopy(original)
    current["files"]["src/main.rs"] = dict(CURRENT_MAIN)
    current.update(schema="hepta.runtime.current-authority-reference-inputs.v2",
                   source_commit=RUNTIME["commit"], source_tree=RUNTIME["tree"])
    restored = copy.deepcopy(current)
    restored["files"]["src/main.rs"] = original["files"]["src/main.rs"]
    for name in ("schema", "source_commit", "source_tree"):
        restored[name] = original[name]
    require(restored == original and all(current["files"][name] == row for name, row in original["files"].items()
                                        if name != "src/main.rs"), "whole original 29-input inverse differs")
    return current, {"schema": "hia.current-reference-input-profile-inverse.v1", "original": pin(raw),
        "original_schema": original["schema"], "original_source_commit": original["source_commit"],
        "original_source_tree": original["source_tree"], "current_runtime_source": RUNTIME,
        "only_changed_file": "src/main.rs", "previous_current_comparison_file": original["files"]["src/main.rs"],
        "actual_current_comparison_file": CURRENT_MAIN, "unchanged_original_input_files": 28,
        "complete_original_table_inverse_exact": True, "historical_rust_target_unchanged": True,
        "current_rust_middleware_qualified": False}


def derive(raw):
    require(pin(raw) == ORIGINAL_PIN, "complete original 243-row reference qualifier differs")
    text = raw.decode()
    equality = '''        require(serial_record["images"] == kernel_record["images"]
                and serial_record["compiler"] == kernel_record["compiler"]
                and serial_record["compiler_image"] == kernel_record["compiler_image"],
                "serial and kernel current image/compiler owners differ")
'''
    edits = [
        ('    source = document(author / HERE / "INPUTS.json")\n',
         '    source, input_relation = current_reference_inputs(root, author)\n'),
        ('source["schema"] == "hepta.runtime.current-authority-reference-inputs.v1"',
         'source["schema"] == "hepta.runtime.current-authority-reference-inputs.v2"'),
        ('git(root, "rev-parse", "HEAD:" + name) == expected["git_blob"]',
         'current_reference_git_input(root, name, expected) == expected["git_blob"]'),
        ('            "qualification_inputs": source}, captured\n',
         '            "qualification_inputs": source, "input_profile_relation": input_relation}, captured\n'),
        ('    output.mkdir(mode=0o700)\n', '    output.mkdir(mode=0o700)\n    current_reference_claim(output)\n'),
        ('hepta.runtime.current-authority-original-reference.v1', 'hepta.runtime.current-authority-original-reference.v2'),
        ('        comparison = compare_source(captured)\n',
         '        current_reference_admit(args, output, source)\n        comparison = compare_source(captured)\n'),
        (equality, '        current_reference_same_owner(serial_record, kernel_record)\n'),
        ('            prior_executable_or_fixed_outputs_reused=False, source_clean_after=True)\n',
         '            prior_executable_or_fixed_outputs_reused=False, source_clean_after=True,\n'
         '            complete_current_upstream_readback=current_reference_proof())\n'),
    ]
    for previous, current in edits:
        require(text.count(previous) == 1, "one complete original reference context required: " + previous[:100])
        text = text.replace(previous, current, 1)
    restored = text
    for previous, current in reversed(edits):
        require(restored.count(current) == 1, "complete reference inverse context differs")
        restored = restored.replace(current, previous, 1)
    require(restored.encode() == raw, "whole original reference qualifier inverse differs")
    before, after = ast.parse(raw), ast.parse(text)
    unchanged = ("segment", "compare_source", "line_rows", "capture_domains", "replay_result", "seed_registry")
    for name in unchanged:
        nodes = [[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
                 for tree in (before, after)]
        require(tuple(map(len, nodes)) == (1, 1)
                and ast.dump(nodes[0][0], include_attributes=False) == ast.dump(nodes[1][0], include_attributes=False),
                "complete original reference function changed: " + name)
    constants = lambda tree: {node.targets[0].id: ast.dump(node.value, include_attributes=False)
        for node in tree.body if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and node.targets[0].id in ("TARGET", "DOMAINS", "TARGET_FILES", "SCOPE")}
    require(constants(before) == constants(after), "original retained Rust target or scope changed")
    return text.encode(), {"schema": "hia.current-reference-whole-source-inverse.v1", "original": pin(raw),
        "current": pin(text.encode()), "edits": edits, "whole_original_source_inverse_exact": True,
        "unchanged_complete_functions": list(unchanged), "original_243_rows_and_all_rust_deadlines_unchanged": True,
        "historical_single_producer_upstream_replaced_by_complete_current_readers": True,
        "original_target_or_function_source_substitution": False, "native_execution_inferred_from_source": False}


def producer_record(evidence, include_fixture):
    members = evidence.members
    images = {}
    for member in members:
        key = pin(member["source"])["sha256"]
        require(key not in images, "duplicate actual nine-member source")
        images[key] = pin(member["image"])
    require(len(images) == 9, "exact actual nine-member original image cohort required")
    custody = evidence.pair.custody
    return {"runtime_source": evidence.owner.runtime_tuple,
        "compiler_source": evidence.owner.expected_hepta,
        "compiler_mode": evidence.api.CURRENT_MODE,
        "actual_compiler_custody": evidence.report["compiler_custody"],
        "compiler_source_manifest": custody["source_manifest"],
        "cold_compiler": custody["cold_compiler"],
        "baseline_modular_chain": custody["baseline"],
        "recursive_bool_generations": custody["generations"],
        "images": images, "complete_original_producer_readback": True,
        "complete_original_entropy_fixture_readback": bool(include_fixture)}


def same_owner(serial, kernel):
    # Each CompilerPair physically binds its own original absolute Runtime and
    # producer paths inside an independent live reader process. These shared
    # fields establish the same source lineage and actual nine-image cohort;
    # the two complete descriptors remain separate in the returned records.
    keys = ("runtime_source", "compiler_source", "compiler_mode", "compiler_source_manifest",
            "cold_compiler", "baseline_modular_chain", "recursive_bool_generations", "images")
    require(all(serial[name] == kernel[name] for name in keys)
            and serial["complete_original_producer_readback"] is True
            and kernel["complete_original_producer_readback"] is True
            and serial["complete_original_entropy_fixture_readback"] is True,
            "serial and kernel actual complete source/producer/image cohorts differ")


def run(args):
    author = Path(__file__).resolve().parents[2]
    io_path = author / HERE / "run_os.py"
    io_raw = io_path.read_bytes()
    require(pin(io_raw) == IO_PIN, "complete captured reference IO adapter differs")
    io = types.ModuleType("_reference_captured_io")
    io.__file__ = str(io_path)
    exec(compile(io_raw, str(io_path), "exec", dont_inherit=True), io.__dict__)
    require(io.read(io_path) == io_raw, "reference IO source changed during capture")
    support_path = author / "authoring/current_authority/qualify_images.py"
    support_raw = io.read(support_path)
    require(pin(support_raw) == io.SUPPORT_PIN, "complete original reference Git source reader differs")
    support = io.captured("_reference_original_serial_support", support_path, support_raw)
    _, author_identity = support.producer(args.producer_commit)
    names = [HERE + "/" + name for name in ("run_reference.py", "serial_readback.py", "packing_readback.py",
             "packing_semantics.py", "run_os.py", "reader_session.py")]
    names += [ORIGINAL + "/" + name for name in ("qualify_reference.py", "INPUTS.json", "README.md")]
    names += ["authoring/current_authority/qualify_images.py"]
    rows = {name: support.git_file(author, args.producer_commit, name) for name in names}
    sources = {name: io.read(author / name) for name in names}
    stamp = lambda path: tuple(getattr(path.lstat(), key) for key in
        ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
    stamps = {name: stamp(author / name) for name in names}
    require(all(rows[name] == {**pin(raw), "mode": "100644", "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()} for name, raw in sources.items()),
        "actual complete reference driver source changed before execution")
    raw = sources[ORIGINAL + "/qualify_reference.py"]
    derived, relation = derive(raw)
    selected_inputs, input_relation = input_profile(sources[ORIGINAL + "/INPUTS.json"])
    require({"commit": args.expected_runtime_commit, "tree": args.expected_runtime_tree} == RUNTIME,
            "explicit current comparison profile belongs to another Runtime source")
    runtime = args.runtime.resolve(strict=True)
    roots = {"serial": args.serial_runtime.resolve(strict=True), "kernel": args.kernel_runtime.resolve(strict=True)}
    require(runtime == roots["kernel"], "original reference source must use the selected kernel Runtime")
    current_sources = {}
    for label, root in roots.items():
        path = root / "scripts/public_current_member_compiler.py"
        raw = io.read(path)
        row = support.git_file(root, args.expected_runtime_commit, "scripts/public_current_member_compiler.py")
        require(row == {**pin(raw), "mode": "100644", "git_blob": hashlib.sha1(
            b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()},
            "complete actual independent reader compiler source differs")
        current_sources[label] = {"path": path, "raw": raw, "pin": row, "identity": stamp(path)}
    modules = {name: io.captured("_reference_captured_" + name.removesuffix(".py"), author / HERE / name,
                                sources[HERE + "/" + name])
               for name in ("packing_readback.py", "packing_semantics.py", "serial_readback.py", "reader_session.py")}
    claims, contexts, states, sessions = [], [], {}, {}
    def source_recheck():
        require(support.producer(args.producer_commit)[1] == author_identity
                and all(io.read(author / name) == raw and stamp(author / name) == stamps[name] for name, raw in sources.items())
                and all(io.read(row["path"]) == row["raw"] and stamp(row["path"]) == row["identity"]
                    and support.git_file(roots[label], args.expected_runtime_commit,
                        "scripts/public_current_member_compiler.py") == row["pin"]
                    for label, row in current_sources.items()),
                "complete current reference author or actual compiler source changed")
    def claim(path):
        require(not claims and path == args.output.absolute(), "one original exclusive reference output required")
        claims.append((path, path.stat().st_dev, path.stat().st_ino))
    def inputs(root, original_author):
        require(root == runtime and original_author == author
                and io.read(author / ORIGINAL / "INPUTS.json") == sources[ORIGINAL + "/INPUTS.json"],
                "actual complete reference input owner differs")
        return copy.deepcopy(selected_inputs), copy.deepcopy(input_relation)
    def git_input(root, name, expected):
        require(root == runtime and selected_inputs["files"].get(name) == expected,
                "reference Git input leaves its selected original source table")
        return input_git_blob(support, root, args.expected_runtime_commit, name, expected)
    def admit(actual_args, output, original_source):
        require(actual_args is args and not contexts and claims and output == claims[0][0],
                "one original reference invocation is required")
        source_recheck()
        require(original_source["runtime_source"] == RUNTIME
                and all(pin(io.read(root / "native/runtime_mcp_sources.json")) == original_source["source_binding"]
                        for root in roots.values()), "both original Runtime source bindings are required")
        contexts.append(original_source)

    def make_reader(label, folder, digest):
        serial = label == "serial"
        selected_root = roots[label]
        selected_source = current_sources[label]
        def factory():
            source_recheck()
            # This process has not installed any other compiler context. The
            # original module/output namespace guards run without modification.
            sys.path.insert(0, str(selected_root / "scripts"))
            api = io.captured("public_current_member_compiler", selected_source["path"], selected_source["raw"])
            owner = api.CurrentPublicCompiler(selected_root, args.hepta, args.cold,
                args.output.absolute() / (label + "-compiler"),
                expected_runtime_commit=args.expected_runtime_commit, expected_runtime_tree=args.expected_runtime_tree,
                expected_hepta_commit=args.expected_hepta_commit, expected_hepta_tree=args.expected_hepta_tree,
                compiler_profile=args.compiler_profile, g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)
            require(owner.runtime_tuple == contexts[0]["runtime_source"]
                    and pin(owner.binding_raw) == contexts[0]["source_binding"],
                    "independent complete compiler context differs from the original source view")
            if serial:
                evidence = modules["serial_readback.py"].SerialEvidence(owner, folder, digest, args.serial_driver,
                    args.serial_driver_sha256, args.serial_producer_commit, api, modules["packing_readback.py"])
            else:
                evidence = modules["packing_readback.py"].PackingEvidence(owner, folder, digest, args.packing_driver,
                    args.packing_driver_sha256, args.packing_producer_commit, api)
                evidence.behavior_proof = modules["packing_semantics.py"].check(evidence)
            def snapshot():
                source_recheck()
                if serial:
                    actual_proof = evidence.proof()
                else:
                    evidence.recheck()
                    actual_proof = {"initial_full_buffers": evidence.buffer_proof,
                                    "packing_and_kernel_behavior": evidence.behavior_proof}
                require(evidence.folder == folder and pin(evidence.report_raw)["sha256"] == digest,
                        "independent reader changed its selected original evidence")
                return {"report": evidence.report,
                    "record": {"path": str(folder / "QUALIFICATION.json"), **pin(evidence.report_raw),
                               **producer_record(evidence, serial)}, "proof": actual_proof}
            return snapshot
        request = {"schema": "hia.current-reference-upstream-reader-request.v1", "role": label,
            "runtime_root": str(selected_root), "runtime_source": RUNTIME,
            "qualification_author": author_identity, "actual_driver_sources": rows,
            "actual_compiler_source": selected_source["pin"],
            "hepta_root": str(args.hepta), "hepta_source": {"commit": args.expected_hepta_commit,
                "tree": args.expected_hepta_tree}, "cold_report": str(args.cold),
            "compiler_profile": args.compiler_profile, "g3_baseline": str(args.g3_baseline),
            "g3_generations": str(args.g3_generations), "evidence": str(folder), "report_sha256": digest,
            "original_driver": str(args.serial_driver if serial else args.packing_driver),
            "original_driver_sha256": args.serial_driver_sha256 if serial else args.packing_driver_sha256,
            "original_producer_commit": args.serial_producer_commit if serial else args.packing_producer_commit}
        result = modules["reader_session.py"].ReaderSession(factory, args.output.absolute() / (label + "-reader"),
            request, other_sessions=tuple(sessions.values()))
        sessions[label] = result
        return result

    def upstream(folder, digest, expected_status, source):
        require(len(contexts) == 1, "complete current reference compiler context is missing")
        folder = Path(folder).absolute()
        serial = folder == args.serial_capture.resolve(strict=True)
        require(serial or folder == args.kernel_capture.resolve(strict=True), "unexpected current reference upstream")
        label = "serial" if serial else "kernel"
        expected = (args.serial_receipt_sha256 if serial else args.kernel_receipt_sha256)
        require(digest == expected and source == contexts[0], "selected reference upstream identity differs")
        session = sessions[label] if label in sessions else make_reader(label, folder, digest)
        value = session.recheck()
        require(value["report"]["status"] == expected_status
                and value["record"]["path"] == str(folder / "QUALIFICATION.json")
                and value["record"]["sha256"] == digest, "actual current reference upstream result differs")
        if label in states:
            require(value == states[label], "complete independent upstream changed during Rust replay")
        states[label] = value
        return value["report"], value["record"]
    def proof():
        require(set(states) == {"serial", "kernel"}, "both complete actual upstreams are required")
        source_recheck()
        for label, session in sessions.items():
            if not session.closed:
                require(session.finish() == states[label], "upstream changed at the reader's final physical recheck")
            session.recheck_transcripts()
            require(session.reaped and session.returncode == 0, "complete upstream reader did not terminate normally")
        return {"schema": "hia.current-reference-upstream-readback.v1", "serial": states["serial"]["proof"],
            "packing_initial_full_buffers": states["kernel"]["proof"]["initial_full_buffers"],
            "packing_and_kernel_behavior": states["kernel"]["proof"]["packing_and_kernel_behavior"],
            "independent_live_readers": {label: session.receipt() for label, session in sessions.items()},
            "original_absolute_compiler_custody_fields_preserved": True,
            "historical_rust_target_only": True, "current_rust_replay_qualified": False}
    module = io.captured("_current_full_original_reference", author / ORIGINAL / "qualify_reference.py", derived,
        {"current_reference_inputs": inputs, "current_reference_claim": claim,
         "current_reference_git_input": git_input,
         "current_reference_admit": admit, "current_reference_same_owner": same_owner,
         "current_reference_proof": proof})
    # Only the old single-producer admission is replaced. The complete original
    # Rust build/replay, source comparison, row readers and deadlines stay intact.
    module.upstream = upstream
    result, error = None, None
    try:
        source_recheck()
        result = module.qualify(args)
        proof()
        return result
    except BaseException:
        error = traceback.format_exc()
        raise
    finally:
        cleanup_errors = []
        for session in sessions.values():
            if not session.closed:
                try:
                    session.abort()
                except BaseException as exception:
                    cleanup_errors.append(exception)
        if claims:
            folder, device, inode = claims[0]
            require((folder.stat().st_dev, folder.stat().st_ino) == (device, inode), "reference output owner changed")
            report = {"schema": "hia.current-reference-driver.v1", "status": "PASS" if result is not None and error is None and not cleanup_errors else "FAIL",
                "runtime_source": RUNTIME, "qualification_author": author_identity,
                "actual_driver_sources": rows, "actual_public_compiler_sources": {
                    label: {"path": str(row["path"]), **row["pin"]} for label, row in current_sources.items()},
                "input_profile_relation": input_relation, "complete_original_qualifier_relation": relation,
                "original_243_rows_and_rust_deadlines_unchanged": True,
                "historical_rust_target_only": True, "current_rust_replay_qualified": False,
                "production_activated": False, "error": error,
                "reader_processes": {label: session.receipt() for label, session in sessions.items()},
                "reader_cleanup_errors": [repr(value) for value in cleanup_errors]}
            with (folder / "executed-qualify_reference.py").open("xb") as handle:
                handle.write(derived)
            with (folder / "CURRENT_REFERENCE_DRIVER.json").open("xb") as handle:
                handle.write((json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
        if cleanup_errors:
            raise ExceptionGroup("independent reference readers were not cleaned up", cleanup_errors)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output", "g3-baseline", "g3-generations", "serial-capture",
                 "kernel-capture", "serial-driver", "packing-driver", "serial-runtime", "kernel-runtime"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--registry-cache", type=Path)
    for name in ("producer-commit", "expected-runtime-commit", "expected-runtime-tree", "expected-hepta-commit",
                 "expected-hepta-tree", "compiler-profile", "serial-receipt-sha256", "kernel-receipt-sha256",
                 "serial-driver-sha256", "packing-driver-sha256", "serial-producer-commit", "packing-producer-commit"):
        parser.add_argument("--" + name, required=True)
    result = run(parser.parse_args())
    print(json.dumps({"status": result["status"], "original_rows": result["original_rows"], "scope": result["scope"]}), flush=True)
