#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Capture the complete original eight-group corpus using actual current images.

This runs the original test program, including its original corpus exporter,
without the separate serial private-state observer. Both complete captures are
retained; no fields are removed from an earlier actual observation. The actual
current cache products are reused with complete physical custody, never claimed
as new compilations. The original per-replay sixty-second limit remains fixed.
"""
from __future__ import annotations
import argparse
import gzip
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_images as support
import qualify_packing as packing
import qualify_clear as clear

HERE, RETAINED = support.HERE, packing.RETAINED
pin, read, put, require, encode = (getattr(support, key) for key in ("pin", "read", "put", "require", "encode"))
CACHE_REPORT = {"bytes": 31886, "sha256": "aa7e850e5724832ea6368aad1de3478bea0cd86d0d8dbc5b46dc089c82b48e7f"}
CORPUS = {"bytes": 16804536, "sha256": "0fb2139e283d23c148a257c0967f93bc064a2ed2e3d8130455243ea7adf9886f"}
TEST = "tests/hia_native/test_caller_authority.py"


def snapshot(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_dir():
            require(path.resolve(strict=True) == path, "linked current product directory")
        else:
            result[path.relative_to(root).as_posix()] = {**pin(read(path)), "mode": path.stat().st_mode & 0o777}
    return result


def execute(command, env, output):
    started, process = time.monotonic_ns(), None
    row = {"schema": "hepta.runtime.current-authority-controller-process.v1", "command": command,
           "timeout_seconds": 60, "timed_out": False, "start_new_session": True}
    try:
        with (output / "controller.stdout").open("xb") as stdout, (output / "controller.stderr").open("xb") as stderr:
            process = subprocess.Popen(command, cwd=output, env=env, stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, start_new_session=True)
            row.update(pid=process.pid, pgid=process.pid, parent_pid=os.getpid())
            try:
                row["returncode"] = process.wait(timeout=60)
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
        row["elapsed_ns"] = time.monotonic_ns() - started
        for stream in ("stdout", "stderr"):
            path = output / ("controller." + stream)
            if path.exists():
                row[stream] = pin(read(path))
        put(output / "controller.process.json", row)
    require(row["returncode"] == 0 and not row["timed_out"], "complete original eight-group controller failed")
    return row


def qualify(args):
    author, producer = clear.identity(args.producer_commit)
    runtime, prior, output = args.runtime.resolve(strict=True), args.cache.resolve(strict=True), args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(), "fresh controller output required")
    output.mkdir(mode=0o700)
    scope = {"original_eight_group_program_executed": False, "reused_actual_current_products": True,
             "fresh_native_compilations": 0, "original_rust_replay_executed": False,
             "historical_corpus_relabelled": False, "candidate_images_qualified": False,
             "current_rust_replay_qualified": False, "public_route_qualified": False,
             "production_activated": False, "whole_runtime_replaced": False}
    report = {"schema": "hepta.runtime.current-authority-controller-qualification.v1", "status": "INCOMPLETE",
              "scope": scope, "qualification_author": producer}
    try:
        inputs = json.loads(read(author / HERE / "CONTROLLER_INPUTS.json"))
        require(inputs["schema"] == "hepta.runtime.current-authority-controller-inputs.v1", "controller input contract differs")
        captured = {}
        for name, expected in inputs["files"].items():
            require(support.git_file(runtime, args.expected_runtime_commit, name) == expected,
                    "complete original controller input differs: " + name)
            captured[name] = read(runtime / name)
        cache_raw = read(prior / "QUALIFICATION.json")
        require(pin(cache_raw) == CACHE_REPORT, "actual complete cache qualification differs")
        cache = json.loads(cache_raw)
        require(cache["status"] == "CURRENT_NATIVE_ORIGINAL_PACKER_CACHE_CHECKOUT_PASS"
                and cache["runtime_source"] == {"commit": args.expected_runtime_commit, "tree": args.expected_runtime_tree},
                "current cache belongs to another source tuple")
        sys.path.insert(0, str(runtime / "scripts"))
        from public_current_member_compiler import CurrentPublicCompiler
        compiler = CurrentPublicCompiler(runtime, args.hepta, args.cold, output / "compiler",
            expected_runtime_commit=args.expected_runtime_commit, expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit, expected_hepta_tree=args.expected_hepta_tree,
            compiler_profile=args.compiler_profile)
        require(compiler.identity == cache["compiler"] and pin(compiler.binding_raw) == cache["source_binding"],
                "current controller admission differs from actual cache construction")
        manifests = sorted((prior / "cache/composition").glob("*/manifest.json"))
        require(len(manifests) == 1 and pin(read(manifests[0])) == cache["manifest"], "complete actual composition manifest differs")
        manifest = manifests[0]
        metadata = json.loads(read(manifest))
        require(pin(read(manifest.parent / "native-authority.elf")) == cache["executable"], "complete actual packed executable differs")
        scope_manifest = prior / "scope-fixture/manifest.json"
        require(pin(read(scope_manifest)) == cache["scope_fixture"], "actual native fixture scope differs")
        prior_snapshot = {name: snapshot(prior / name) for name in ("cache", "scope-fixture", "source-view")}
        view = output / "source-view"
        for name in prior_snapshot["source-view"]:
            put(view / name, read(prior / "source-view" / name))
        require(captured[RETAINED + "/" + TEST] == captured[support.REFERENCE + "/" + TEST],
                "complete original controller bodies disagree")
        put(view / TEST, captured[RETAINED + "/" + TEST])
        require(pin(read(view / "tests/hia_native/authority_native_harness.py"))["sha256"]
                == cache["source_relations"]["harness"]["current"]["sha256"], "actual current harness relation differs")
        profile = json.loads(read(view / "native/authority_profile.json"))
        require(len(profile["members"]) == len(metadata["members"]) == 9, "complete authority source inventory differs")
        for member in profile["members"]:
            require(read(view / member["source"]) == captured[member["source"]]
                    and pin(captured[member["source"]])["sha256"] == member["source_sha256"],
                    "current controller actual source differs")
        view_snapshot = snapshot(view)
        env = dict(os.environ)
        env.pop("HIA_AUTHORITY_REFERENCE", None)
        env.update(HIA_AUTHORITY_MANIFEST=str(manifest.parent / "module_00.json"),
                   HIA_AUTHORITY_LOADER_MANIFEST=str(manifest.parent / "module_08.json"),
                   HIA_SCOPE_MANIFEST=str(scope_manifest), HIA_AUTHORITY_TEST_REPORT=str(output / "controller-report.json"),
                   HIA_AUTHORITY_CORPUS_DIR=str(output / "controller"))
        process = execute([sys.executable, "-I", "-B", str(view / TEST)], env, output)
        result = json.loads(read(output / "controller-report.json"))
        require(result["status"] == "PASS" and result["tests_run"] == result["expected_tests"] == 8
                and result["counts"] == result["expected_counts"] and result["counts_match"] is True
                and result["rust_corpus_rows"] == 122
                and all(result[key] == 0 for key in ("failures", "errors", "skipped", "expected_failures", "unexpected_successes")),
                "complete original eight-group domain differs")
        packed = read(output / "controller/authority_cases.jsonl.gz")
        corpus = gzip.decompress(packed)
        require(pin(corpus) == CORPUS, "complete original exported wire corpus differs")
        corpus_report = json.loads(read(output / "controller/native-corpus.json"))
        require(corpus_report["native_report"] == result and corpus_report["rows"] == 122
                and corpus_report["raw_sha256"] == CORPUS["sha256"]
                and corpus_report["gzip_sha256"] == pin(packed)["sha256"], "actual corpus export custody differs")
        compiler._recheck()
        require(clear.identity(args.producer_commit)[1] == producer and snapshot(view) == view_snapshot
                and all(snapshot(prior / name) == value for name, value in prior_snapshot.items())
                and all(read(runtime / name) == raw for name, raw in captured.items())
                and read(prior / "QUALIFICATION.json") == cache_raw, "controller source or actual predecessor changed")
        scope["original_eight_group_program_executed"] = True
        report.update(status="CURRENT_NATIVE_ORIGINAL_CONTROLLER_CORPUS_PASS", runtime_source=compiler.runtime_tuple,
            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, compiler_image=pin(read(compiler.compiler)),
            prior_cache_qualification=CACHE_REPORT, actual_composition_manifest=cache["manifest"],
            actual_scope_manifest=cache["scope_fixture"], complete_original_test_program=pin(captured[RETAINED + "/" + TEST]),
            original_inputs=inputs, process=process, result=result, source_view=view_snapshot,
            actual_prior_products=prior_snapshot, complete_corpus=CORPUS, compressed_corpus=pin(packed),
            actual_corpus_report=pin(read(output / "controller/native-corpus.json")),
            original_program_and_corpus_exporter_unchanged=True, original_replay_deadline_seconds=60)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        put(output / "QUALIFICATION.json", report)


if __name__ == "__main__":
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "cache", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--producer-commit", required=True)
    parser.add_argument("--compiler-profile", required=True)
    result = qualify(parser.parse_args())
    print(json.dumps({"status": result["status"], "scope": result["scope"]}), flush=True)
