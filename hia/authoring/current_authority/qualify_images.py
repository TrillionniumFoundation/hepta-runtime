#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the complete original serial authority bodies on actual current images.

This is a candidate qualification author, separately identified by its clean Git
tuple. It does not mint a production profile. The installed public authority,
kernel, transport, packer, current Rust replay and clear-loop domains remain
separate obligations until their actual executions have also been admitted.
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
import stat
import subprocess
import sys
import time
import traceback
import types

HERE = "authoring/current_authority"
REFERENCE = "tests/hia_native/public_authority_ci/owner-reference"
CASE = "tests/hia_native/caller_owner_export"
PROFILE = "native/caller_owner_export_profile.json"
FIXTURE = "tests/hia_native/scope_entropy_fixture.hepta"
PUBLIC_COMPILER = "scripts/public_current_member_compiler.py"
OLD_PROFILE = "1bc46dd775110425c5350efa66cc1ccef3d393cd190a335e6717e013b369e367"
OLD_FIXTURE_IMAGE = "e7fd77ba95a5f8ad13de09e1e06455437002b8305b5533b4f9ba9d7a97ed632d"
SCOPE = {"serial_original_bodies_only": True, "candidate_images_qualified": False,
         "kernel_qualified": False, "transport_qualified": False,
         "packer_qualified": False, "current_rust_replay_qualified": False,
         "clear_loop_qualified": False, "public_route_qualified": False,
         "whole_public_graph_current": False, "production_activated": False}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read(path):
    path = Path(path)
    before = path.lstat()
    require(path.absolute() == path.resolve(strict=True) and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, "ordinary canonical source required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields), "source changed during read")
    return raw


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(value if isinstance(value, bytes) else encode(value))
    path.chmod(0o644)


def git(root, *arguments):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *arguments],
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0"),
        timeout=30)


def git_file(root, commit, name):
    raw = git(root, "ls-tree", "-z", commit, "--", ":(literal)" + name)
    require(raw.count(b"\0") == 1, "source Git member missing or ambiguous: " + name)
    meta, actual = raw[:-1].split(b"\t", 1)
    mode, kind, oid = meta.split()
    require(actual.decode() == name and kind == b"blob" and mode in (b"100644", b"100755"),
            "source Git file kind differs")
    data = read(root / name)
    require(hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() == oid.decode()
            and stat.S_IMODE((root / name).stat().st_mode) == (0o755 if mode == b"100755" else 0o644),
            "physical source differs from its actual Git member: " + name)
    return {**pin(data), "git_blob": oid.decode(), "mode": mode.decode()}


def producer(expected_commit):
    root = Path(__file__).resolve().parents[2]
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected_commit
            and not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
            "candidate qualification author must have its exact clean Git tuple")
    paths = [HERE + "/" + name for name in ("qualify_images.py", "INPUTS.json", "README.md")]
    rows = {name: git_file(root, expected_commit, name) for name in paths}
    return root, {"commit": expected_commit, "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip(),
                  "files": rows}


def capture_inputs(root, author, runtime_commit):
    inputs = json.loads(read(author / HERE / "INPUTS.json"))
    require(inputs["schema"] == "hepta.runtime.current-authority-original-inputs.v1",
            "authority input contract differs")
    captured = {}
    for name, expected in inputs["files"].items():
        require(git_file(root, runtime_commit, name) == expected, "complete original input differs: " + name)
        captured[name] = read(root / name)
    return inputs, captured


def derive_support(raw, profile_sha, fixture_sha):
    """Rebase three identity/import contexts; preserve every semantic guard."""
    changes = [
        ("from hia_native_loader import NativeModule\n",
         "from current_authority_candidate_adapter import NativeModule\n"),
        ('PROFILE_SHA = "' + OLD_PROFILE + '"', 'PROFILE_SHA = "' + profile_sha + '"'),
        ('FIXTURE_IMAGE = "' + OLD_FIXTURE_IMAGE + '"', 'FIXTURE_IMAGE = "' + fixture_sha + '"')]
    text = raw.decode()
    for old, new in changes:
        require(text.count(old) == 1, "original authority identity context differs")
        text = text.replace(old, new, 1)
    inverse = text
    for old, new in reversed(changes):
        require(inverse.count(new) == 1, "authority source inverse context differs")
        inverse = inverse.replace(new, old, 1)
    require(inverse.encode() == raw, "whole original native support inverse differs")
    def guards(value):
        return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(value))
                if isinstance(node, (ast.Assert, ast.Raise))]
    require(guards(text) == guards(raw), "original authority assertion or refusal changed")
    return text.encode(), {"prior": pin(raw), "current": pin(text.encode()), "changes": changes,
        "whole_original_inverse_exact": True, "all_original_assert_and_raise_nodes_exact": True,
        "historical_profile_and_fixture_identity_executed": False,
        "actual_current_compiler_opener_required": True}


def module(name, path, raw):
    require(name not in sys.modules, "qualification module already loaded: " + name)
    value = types.ModuleType(name)
    value.__file__ = str(path)
    sys.modules[name] = value
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value


def build_fixture(compiler, path):
    """Use the original generic compiler for a separately Git-bound test input.

    The fixture is not represented as a Runtime source-binding member. Its real
    compiler receipt and projected original ABI are captured and rechecked at
    every open, separately from CurrentPublicCompiler's own member registry.
    """
    from public_current_member_compiler import project_manifest
    compiler._recheck()
    source_raw = read(path)
    manifest = compiler._core.compile("current-authority-entropy-fixture", path)
    raw = read(manifest)
    native = json.loads(raw)
    image = read(manifest.parent / native["image"])
    receipt_raw = read(manifest.parent / "build.json")
    receipt = json.loads(receipt_raw)
    require(receipt["compiler_dependency"] == compiler.identity
            and native["source_sha256"] == pin(source_raw)["sha256"]
            and native["image_sha256"] == pin(image)["sha256"]
            and read(manifest.parent / native["source"]) == source_raw,
            "actual native fixture construction identity differs")
    projected = manifest.parent / "current-fixture.manifest.json"
    put(projected, project_manifest(native, "standard"))
    saved = {str(p): read(p) for p in (manifest, projected, manifest.parent / "build.json",
             manifest.parent / native["source"], manifest.parent / native["image"], path)}
    def opener(selected, *, manifest_sha256):
        compiler._recheck()
        require(Path(selected) == projected and pin(read(projected))["sha256"] == manifest_sha256
                and all(read(Path(name)) == data for name, data in saved.items()),
                "actual independently source-bound native fixture changed")
        return compiler._loader.NativeModule(projected, manifest_sha256=manifest_sha256)
    return projected, opener, {"source": pin(source_raw), "image": pin(image),
        "original_manifest": pin(raw), "manifest": pin(read(projected)),
        "original_compile_receipt": pin(receipt_raw), "runtime_binding_member": False,
        "independent_original_git_source": True, "native_compilation_executed": True}


def run_child(label, action, output, limit):
    """Own one actual process group with the original per-replay 60s budget."""
    require(limit == 60, "original replay budget differs")
    stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
    started = time.monotonic_ns()
    sys.stdout.flush(); sys.stderr.flush()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            with open(os.devnull, "rb") as inp, stdout.open("xb") as out, stderr.open("xb") as err:
                os.dup2(inp.fileno(), 0); os.dup2(out.fileno(), 1); os.dup2(err.fileno(), 2)
            action()
            sys.stdout.flush(); sys.stderr.flush()
            os._exit(0)
        except BaseException:
            traceback.print_exc()
            sys.stdout.flush(); sys.stderr.flush()
            os._exit(1)
    status, timed = None, False
    try:
        while True:
            found, value = os.waitpid(pid, os.WNOHANG)
            if found:
                status = value
                break
            if time.monotonic_ns() - started >= limit * 1_000_000_000:
                timed = True
                break
            time.sleep(0.01)
    finally:
        # This author created this group and owns its entire lifetime.
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if status is None:
            _, status = os.waitpid(pid, 0)
    row = {"schema": "hepta.runtime.current-authority-process.v1", "label": label,
        "transport": "fork-inherited-actual-current-native-owner", "pid": pid, "pgid": pid,
        "parent_pid": os.getpid(), "returncode": os.waitstatus_to_exitcode(status),
        "timed_out": timed, "timeout_seconds": limit, "elapsed_ns": time.monotonic_ns() - started,
        "stdout": pin(read(stdout)), "stderr": pin(read(stderr)), "owned_group_cleanup_attempted": True}
    put(output / (label + ".process.json"), row)
    require(row["returncode"] == 0 and not timed, "actual authority process failed: " + label)
    return row


def qualify(args):
    author, author_identity = producer(args.producer_commit)
    root, output = args.runtime.resolve(strict=True), args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(), "fresh output required")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-authority-serial-candidate.v1", "status": "INCOMPLETE",
              "scope": SCOPE, "qualification_author": author_identity}
    try:
        inputs, captured = capture_inputs(root, author, args.expected_runtime_commit)
        # Runtime's ordinary current compiler still validates its complete source
        # tuple, original cold evidence, all physical phases and all seven ABIs.
        sys.path.insert(0, str(root / "scripts"))
        from public_current_member_compiler import CurrentPublicCompiler
        compiler = CurrentPublicCompiler(root, args.hepta, args.cold, output / "compiler",
            expected_runtime_commit=args.expected_runtime_commit, expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit, expected_hepta_tree=args.expected_hepta_tree,
            compiler_profile=args.compiler_profile)
        original_profile = json.loads(captured[PROFILE])
        profile = copy.deepcopy(original_profile)
        profile.update(compiler_commit=compiler.identity["commit"], compiler_sha256=compiler.compiler_sha256)
        manifests, members = [], []
        for member in profile["members"]:
            source = root / member["source"]
            require(pin(read(source))["sha256"] == member["source_sha256"], "authority source changed")
            path = compiler.compile("current-authority-" + str(member["id"]), source)
            record = compiler.manifests[str(path)]
            with compiler.open_module(path):
                pass
            member.update(image_sha256=record["image"]["sha256"], image_bytes=record["image"]["bytes"])
            manifests.append(path)
            members.append({"manifest": os.path.relpath(path, output), "manifest_sha256": pin(read(path))["sha256"]})
        require(len(manifests) == 9, "complete authority inventory differs")
        fixture, fixture_open, fixture_record = build_fixture(compiler, root / REFERENCE / FIXTURE)
        view = output / "candidate-source-view"
        for name, raw in captured.items():
            if name.startswith(REFERENCE + "/tests/"):
                put(view / name.removeprefix(REFERENCE + "/"), raw)
        for member in profile["members"]:
            put(view / member["source"], captured[member["source"]])
        profile_raw = encode(profile)
        put(view / PROFILE, profile_raw)
        support_path = view / CASE / "native_support.py"
        prior = read(support_path)
        derived, relation = derive_support(prior, pin(profile_raw)["sha256"], fixture_record["image"]["sha256"])
        support_path.write_bytes(derived)
        graph = output / "candidate-graph.json"
        put(graph, {"members": members, "profile": profile["members"], "candidate_only": True})
        put(output / "candidate-profile-relation.json", {"original": pin(captured[PROFILE]),
            "current": pin(profile_raw), "source_and_capability_fields_unchanged": True,
            "current_images": [compiler.manifests[str(p)] for p in manifests], "scope": SCOPE})
        # Assert the complete capability/source table really is the prior table;
        # only compiler and actual image identities have changed.
        restored = copy.deepcopy(profile)
        for old, new in zip(original_profile["members"], restored["members"], strict=True):
            new.update(image_sha256=old["image_sha256"], image_bytes=old["image_bytes"])
        for key in ("compiler_commit", "compiler_sha256"):
            restored[key] = original_profile[key]
        require(restored == original_profile, "authority profile changed outside current image identities")
        view_rows = {p.relative_to(view).as_posix(): pin(read(p)) for p in view.rglob("*") if p.is_file()}
        def recheck():
            compiler._recheck()
            require(producer(args.producer_commit)[1] == author_identity
                    and all(read(root / name) == raw for name, raw in captured.items())
                    and all(pin(read(view / name)) == value for name, value in view_rows.items()),
                    "candidate author, original input or whole source view changed")
        def execute_body(label):
            recheck()
            bridge = types.ModuleType("current_authority_candidate_adapter")
            def native_module(path, *, manifest_sha256):
                path = Path(path).absolute()
                require(pin(read(path))["sha256"] == manifest_sha256, "actual manifest identity differs")
                if path == fixture:
                    return fixture_open(path, manifest_sha256=manifest_sha256)
                require(path in manifests, "unregistered actual authority manifest")
                return compiler.open_module(path)
            bridge.NativeModule = native_module
            sys.modules[bridge.__name__] = bridge
            # The complete original loader remains present for unused historical
            # fixture imports; every actual module open goes through the bridge.
            module("hia_native_loader", root / "scripts/hia_native_loader.py",
                   read(root / "scripts/hia_native_loader.py"))
            testdir = view / "tests/hia_native"
            case_dir = view / CASE
            module("authority_native_harness", testdir / "authority_native_harness.py",
                   read(testdir / "authority_native_harness.py"))
            module("cases", case_dir / "cases.py", read(case_dir / "cases.py"))
            module("native_support", support_path, read(support_path))
            body = module("current_original_" + label, case_dir / (label + ".py"),
                          read(case_dir / (label + ".py")))
            body.run(types.SimpleNamespace(source_root=view, manifest=graph, fixture_manifest=fixture,
                output=output / label, source_pins_sha256=None))
            recheck()
        limits_ast = ast.parse(captured[REFERENCE + "/" + CASE + "/execution.py"])
        limits = [ast.literal_eval(n.value) for n in limits_ast.body if isinstance(n, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == "LIMITS" for t in n.targets)]
        require(len(limits) == 1 and limits[0]["native-replay"] == limits[0]["legacy-replay"] == 60,
                "original native replay deadlines differ")
        processes = [run_child(name, lambda name=name: execute_body(name), output,
                     limits[0][name + "-replay"]) for name in ("native", "legacy")]
        summaries = {name: json.loads(read(output / name / "summary.json")) for name in ("native", "legacy")}
        require(summaries["native"]["status"] == "PASS" and summaries["native"]["rows"] == 120
                and summaries["native"]["original_rows"] == 105 and summaries["native"]["native_abi_rows"] == 15
                and summaries["native"]["native_calls"] == 493
                and summaries["legacy"]["status"] == "PASS" and summaries["legacy"]["tests_run"] == 8
                and summaries["legacy"]["original_rows"] == 122,
                "complete original serial authority domain differs")
        recheck()
        report.update(status="ORIGINAL_SERIAL_BODIES_CURRENT_NATIVE_PASS", runtime_source=compiler.runtime_tuple,
            source_binding=pin(compiler.binding_raw), compiler=compiler.identity,
            compiler_image=pin(read(compiler.compiler)), original_inputs=inputs,
            native_support_relation=relation, candidate_profile=pin(profile_raw), source_view=view_rows,
            members=compiler.manifests, fixture=fixture_record, processes=processes, results=summaries,
            original_native_and_legacy_test_bodies_unchanged=True,
            original_guard_nodes_unchanged=True, original_replay_deadlines_unchanged=True,
            historical_source_pins_reader_executed=False,
            replacement_source_custody="independent Git author plus complete current Runtime and cold compiler")
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        put(output / "QUALIFICATION.json", report)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--producer-commit", required=True)
    parser.add_argument("--compiler-profile", required=True)
    result = qualify(parser.parse_args())
    print(json.dumps({"status": result["status"], "scope": result["scope"]}), flush=True)
