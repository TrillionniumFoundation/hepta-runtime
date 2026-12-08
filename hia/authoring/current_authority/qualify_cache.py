#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run all four original authority packer/cache/checkout tests on current HIA.

The actual current cold compiler supplies the native builds. The complete
original composition builder retains every source, receipt, copy and embedded
ELF-layout check. Its fixed identities and flat qualification tag are explicitly
rebound, and a checked current-manifest inverse is added. The historical
development bootstrap is not executed or claimed as the current constructor.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_images as support
import qualify_packing as packing
import qualify_os as os_gate
import qualify_clear as clear_gate

HERE, REFERENCE, RETAINED = support.HERE, support.REFERENCE, packing.RETAINED
pin, read, put, require, encode, git = (getattr(support, k) for k in
    ("pin", "read", "put", "require", "encode", "git"))
SCOPE = {"original_four_packer_cache_checkout_tests_executed": False,
    "legacy_development_bootstrap_executed": False, "current_rust_replay_qualified": False,
    "candidate_images_qualified": False, "public_route_qualified": False, "production_activated": False}


def child_suite(action, output):
    """Own the complete test program and its original checkout subprocesses."""
    stdout, stderr = output / "packer.stdout", output / "packer.stderr"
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
            if time.monotonic_ns() - started >= 120_000_000_000:
                timed = True
                break
            time.sleep(0.01)
    finally:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if status is None:
            _, status = os.waitpid(pid, 0)
    row = {"pid": pid, "pgid": pid, "parent_pid": os.getpid(), "timeout_seconds": 120,
           "timed_out": timed, "elapsed_ns": time.monotonic_ns() - started,
           "returncode": os.waitstatus_to_exitcode(status), "stdout": pin(read(stdout)),
           "stderr": pin(read(stderr)), "original_checkout_20_and_30_second_deadlines_unchanged": True}
    put(output / "packer.process.json", row)
    require(row["returncode"] == 0 and not timed, "complete original current cache/checkout program failed")
    return row


def qualify(args):
    author, producer = clear_gate.identity(args.producer_commit)
    runtime, prior, out = args.runtime.resolve(strict=True), args.packing.resolve(strict=True), args.output.absolute()
    require(out.parent.resolve(strict=True) == out.parent and not out.exists(), "fresh current cache output required")
    out.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-authority-cache-qualification.v1", "status": "INCOMPLETE",
              "scope": dict(SCOPE), "qualification_author": producer}
    try:
        inputs = json.loads(read(author / HERE / "CACHE_INPUTS.json"))
        require(inputs["schema"] == "hepta.runtime.current-authority-cache-inputs.v1", "current cache source profile differs")
        captured = {}
        for name, expected in inputs["files"].items():
            require(support.git_file(runtime, args.expected_runtime_commit, name) == expected,
                    "complete original cache input differs: " + name)
            captured[name] = read(runtime / name)
        prior_raw = read(prior / "QUALIFICATION.json")
        require(pin(prior_raw) == os_gate.PACK_REPORT, "independent actual native packing receipt differs")
        qualified = json.loads(prior_raw)
        require(qualified["status"] == "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS"
                and qualified["runtime_source"] == {"commit": args.expected_runtime_commit, "tree": args.expected_runtime_tree},
                "current cache packing source tuple differs")
        sys.path.insert(0, str(runtime / "scripts"))
        from public_current_member_compiler import CurrentPublicCompiler, project_manifest, rebase_loader
        compiler = CurrentPublicCompiler(runtime, args.hepta, args.cold, out / "compiler",
            expected_runtime_commit=args.expected_runtime_commit, expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit, expected_hepta_tree=args.expected_hepta_tree,
            compiler_profile=args.compiler_profile)
        require(compiler.identity == qualified["compiler"] and pin(read(compiler.compiler)) == qualified["compiler_image"],
                "current cache compiler differs from actual native packing")
        profile_raw, provenance_raw = read(prior / "candidate-profile.json"), read(prior / "candidate-provenance.json")
        profile, provenance = json.loads(profile_raw), json.loads(provenance_raw)
        packer_source = read(prior / "generated/current_authority_packer.hepta")
        source_relation = qualified["source_relation"]
        regenerated, regenerated_relation = packing.derive_packer(captured[REFERENCE + "/" + packing.PACKER],
            json.loads(captured[REFERENCE + "/" + support.PROFILE]), profile)
        require(packer_source == regenerated and regenerated_relation == source_relation
                and pin(packer_source) == source_relation["current"]
                and profile["compiler_commit"] == compiler.identity["commit"]
                and profile["compiler_sha256"] == compiler.compiler_sha256,
                "complete current cache packer source derivation differs")
        view = out / "source-view"
        for row in profile["members"]:
            raw = captured[row["source"]]
            require(pin(raw)["sha256"] == row["source_sha256"], "current cache native source differs")
            put(view / row["source"], raw)
        put(view / "native/authority_profile.json", profile_raw)
        put(view / "native/authority_packer_provenance.json", provenance_raw)
        put(view / "native/authority_packer.hepta", packer_source)
        original_builder = captured[RETAINED + "/scripts/hia_native_authority_build.py"]
        builder_changes = [
            ('PROFILE_SHA = "1bc46dd775110425c5350efa66cc1ccef3d393cd190a335e6717e013b369e367"', 'PROFILE_SHA = "' + pin(profile_raw)["sha256"] + '"'),
            ('PACKER_SHA = "ca5dc6711aa8e9d74de0b3972f8f7ea325a515dbf39166406365332ec18f5d3f"', 'PACKER_SHA = "' + pin(packer_source)["sha256"] + '"'),
            ('PROVENANCE_SHA = "4ddfde3bab2de9fea4869fa75f9f5e177023fa900f37f59080575a33b9165880"', 'PROVENANCE_SHA = "' + pin(provenance_raw)["sha256"] + '"'),
            ('"workspace_capacity": 32 << 20, "qualification": "development_fixed_point",',
             '"workspace_capacity": 32 << 20, "qualification": "original_native_cold_admission",'),
            ('    metadata = json.loads(read(path))\n', '    metadata = json.loads(read(path))\n    build.verify_current_manifest(path, metadata)\n')]
        builder_raw, builder_relation = clear_gate.derive(original_builder, builder_changes)
        # The entire original composed verification and all its nested checks
        # remain identical. Only fixed identities/flat provenance above differ.
        def function(raw, name):
            return next(n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef) and n.name == name)
        require(ast.dump(function(original_builder, "build_authority"), include_attributes=False)
                == ast.dump(function(builder_raw, "build_authority"), include_attributes=False),
                "complete original composition builder body changed")
        build_raw, build_relation = clear_gate.derive(captured[RETAINED + "/scripts/hia_native_build.py"], [
            ('HEPTA_COMMIT = "d3e2c90173cf733e42b299d0c4274df4b593a12f"', 'HEPTA_COMMIT = "' + compiler.identity["commit"] + '"'),
            ('HEPTA_TREE = "8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49"', 'HEPTA_TREE = "' + compiler.identity["tree"] + '"')])
        loader_raw, loader_relation = rebase_loader(captured["scripts/hia_native_loader.py"], compiler.identity["commit"])
        qualification_raw, qualification_relation = clear_gate.derive(
            captured[RETAINED + "/scripts/hia_native_authority_qualification.py"], [
            ('PROFILE_SHA = "1bc46dd775110425c5350efa66cc1ccef3d393cd190a335e6717e013b369e367"', 'PROFILE_SHA = "' + pin(profile_raw)["sha256"] + '"')])
        script_rows = {"hia_native_build.py": build_raw, "hia_native_loader.py": loader_raw,
            "hia_native_authority_build.py": builder_raw,
            "hia_native_authority_layout.py": captured[REFERENCE + "/scripts/hia_native_authority_layout.py"],
            "hia_native_entropy_qualification.py": captured[RETAINED + "/scripts/hia_native_entropy_qualification.py"],
            "hia_native_authority_qualification.py": qualification_raw}
        for name, raw in script_rows.items():
            put(view / "scripts" / name, raw)
        for name in ("test_authority_packer.py", "scope_entropy_fixture.hepta", "scope_hex_transport.hepta"):
            put(view / "tests/hia_native" / name, captured[RETAINED + "/tests/hia_native/" + name])
        sys.path.insert(0, str(view / "scripts"))
        loaded = {}
        for name in ("hia_native_build", "hia_native_loader", "hia_native_entropy_qualification",
                     "hia_native_authority_layout", "hia_native_authority_qualification", "hia_native_authority_build"):
            loaded[name] = support.module(name, view / "scripts" / (name + ".py"), script_rows[name + ".py"])
        native_sources = {str(view / row["source"]): captured[row["source"]] for row in profile["members"]}
        native_sources[str(view / "native/authority_packer.hepta")] = packer_source
        for name in ("scope_entropy_fixture.hepta", "scope_hex_transport.hepta"):
            native_sources[str(view / "tests/hia_native" / name)] = captured[RETAINED + "/tests/hia_native/" + name]
        produced = {}
        original_source_view = {str(p): read(p) for p in view.rglob("*") if p.is_file()}
        class CurrentCacheBuild:
            """Original builder API backed by this actual cold-admitted compiler."""
            def __init__(self, hepta, build_root):
                require(Path(hepta).resolve(strict=True) == compiler.hepta, "cache compiler source differs")
                self.root = Path(build_root).absolute()
                self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
                require(self.root.resolve(strict=True) == self.root and not self.root.is_relative_to(runtime)
                        and not self.root.is_relative_to(compiler.hepta), "independent cache area required")
                self.identity = compiler.identity
            def bootstrap(self):
                return compiler._core.bootstrap()
            def _recheck(self):
                compiler._recheck()
                require(all(read(Path(n)) == raw for n, raw in original_source_view.items()), "current cache source view changed")
            def verify_current_manifest(self, path, metadata):
                original = json.loads(read(path.parent / "current-native.original.json"))
                require(metadata == project_manifest(original, "standard"),
                        "current cache complete original manifest projection differs")
            def compile(self, name, source_path, standalone=None):
                path = Path(source_path).resolve(strict=True)
                require(standalone is None and str(path) in native_sources and read(path) == native_sources[str(path)],
                        "current cache compilation source is not admitted")
                if name not in produced:
                    manifest = compiler._core.compile(name, path)
                    original_raw = read(manifest)
                    metadata = json.loads(original_raw)
                    rows = {p.name: read(p) for p in manifest.parent.iterdir() if p.is_file()}
                    require(rows[metadata["source"]] == native_sources[str(path)]
                            and json.loads(rows["build.json"])["compiler_dependency"] == compiler.identity,
                            "current cache actual native compiler record differs")
                    produced[name] = (str(path), rows)
                admitted_path, rows = produced[name]
                require(admitted_path == str(path), "current cache compile name reused for another source")
                folder = self.root / "modules" / name
                folder.mkdir(parents=True, mode=0o700)
                original = json.loads(rows["manifest.json"])
                for filename, raw in rows.items():
                    put(folder / ("current-native.original.json" if filename == "manifest.json" else filename), raw)
                manifest = folder / "manifest.json"
                put(manifest, project_manifest(original, "standard"))
                return manifest
        builder = loaded["hia_native_authority_build"]
        builder.NativeBuild = CurrentCacheBuild
        build_root = out / "cache"
        manifest = builder.build_authority(compiler.hepta, build_root, source_root=view)
        metadata = json.loads(read(manifest))
        executable = read(manifest.parent / metadata["executable"])
        require(pin(executable) == qualified["executable"] and metadata["compiler_commit"] == compiler.identity["commit"],
                "full original cache constructor produced another native executable")
        fixture_build = CurrentCacheBuild(compiler.hepta, build_root)
        fixture_manifest = fixture_build.compile("current-cache-entropy-fixture", view / "tests/hia_native/scope_entropy_fixture.hepta")
        scope_root_manifest = fixture_build.compile("current-cache-scope-hex-fixture", view / "tests/hia_native/scope_hex_transport.hepta")
        fixture_metadata = json.loads(read(fixture_manifest))
        fixture_image = read(fixture_manifest.parent / fixture_metadata["image"])
        require(pin(fixture_image) == {"bytes": 22191, "sha256": "a30e8ad9abcbbf9cdd39bb0a783ad8285823baa8fe8206c0af0a94dfa805be67"},
                "fresh synthetic entropy fixture differs from the serial qualification")
        keys = ("id", "name", "source_sha256", "flags", "call_mask", "input_capacity", "output_capacity", "workspace_capacity")
        scope_profile = [{k: row[k] for k in keys} for row in profile["members"][:8]]
        scope_profile[0].update(name="scope-hex-fixture", call_mask=192,
            source_sha256=pin(captured[RETAINED + "/tests/hia_native/scope_hex_transport.hepta"])["sha256"])
        scope_profile[3]["output_capacity"] = 32
        scope_profile[7] = {"id": 7, "name": "scope-entropy-fixture", "flags": 0, "call_mask": 0,
            "input_capacity": 48, "output_capacity": 128, "workspace_capacity": 128,
            "source_sha256": pin(captured[RETAINED + "/tests/hia_native/scope_entropy_fixture.hepta"])["sha256"]}
        scope_folder = out / "scope-fixture"
        scope_members = []
        for index in range(8):
            original = scope_root_manifest if index == 0 else fixture_manifest if index == 7 else manifest.parent / (f"module_{index:02d}.json")
            item = json.loads(read(original))
            stem = f"module_{index:02d}"
            copied = {**item, "source": stem + ".hepta", "image": stem + ".image.bin"}
            copied_path = scope_folder / (stem + ".json")
            put(copied_path, copied)
            put(scope_folder / copied["source"], read(original.parent / item["source"]))
            put(scope_folder / copied["image"], read(original.parent / item["image"]))
            scope_members.append({"manifest": copied_path.name, "manifest_sha256": pin(read(copied_path))["sha256"],
                                  "source_sha256": copied["source_sha256"], "image_sha256": copied["image_sha256"]})
        scope_manifest = scope_folder / "manifest.json"
        put(scope_manifest, {"schema": "hepta.runtime.native-composition.v1", "compiler_commit": compiler.identity["commit"],
            "compiler_sha256": compiler.compiler_sha256, "members": scope_members, "profile": scope_profile,
            "qualification_fixture": True, "synthetic_entropy": True, "standalone_scope_executable_claimed": False})
        harness_raw, harness_relation = clear_gate.derive(captured[RETAINED + "/tests/hia_native/authority_native_harness.py"], [
            ("require(sha(profile_raw) == '1bc46dd775110425c5350efa66cc1ccef3d393cd190a335e6717e013b369e367'", "require(sha(profile_raw) == '" + pin(profile_raw)["sha256"] + "'"),
            ("'e7fd77ba95a5f8ad13de09e1e06455437002b8305b5533b4f9ba9d7a97ed632d' if index == 7", "'" + pin(fixture_image)["sha256"] + "' if index == 7")])
        put(view / "tests/hia_native/authority_native_harness.py", harness_raw)
        original_source_view[str(view / "tests/hia_native/authority_native_harness.py")] = harness_raw
        def recheck():
            fixture_build._recheck()
            require(clear_gate.identity(args.producer_commit)[1] == producer
                    and all(read(runtime / n) == raw for n, raw in captured.items())
                    and read(prior / "QUALIFICATION.json") == prior_raw
                    and read(manifest.parent / metadata["executable"]) == executable,
                    "current cache author, source or qualified executable changed")
        def original_program():
            recheck()
            os.environ.update(HIA_AUTHORITY_ELF_MANIFEST=str(manifest), HIA_HEPTA_DIR=str(compiler.hepta),
                HIA_SCOPE_MANIFEST=str(scope_manifest), HIA_AUTHORITY_PACKER_REPORT=str(out / "packer.json"))
            original = captured[RETAINED + "/tests/hia_native/test_authority_packer.py"]
            test = support.module("_current_complete_original_packer_program", view / "tests/hia_native/test_authority_packer.py", original)
            main = [n for n in ast.parse(original).body if isinstance(n, ast.If) and
                    ast.dump(n.test, include_attributes=False) == ast.dump(ast.parse("__name__ == '__main__'", mode="eval").body, include_attributes=False)]
            require(len(main) == 1, "complete original test main program differs")
            test.__dict__["__name__"] = "__main__"
            try:
                exec(compile(ast.Module(body=main, type_ignores=[]), str(view / "tests/hia_native/test_authority_packer.py"), "exec"), test.__dict__)
            except SystemExit as done:
                require(done.code == 0, "complete original packer unittest main failed")
            recheck()
        recheck()
        process = child_suite(original_program, out)
        result = json.loads(read(out / "packer.json"))
        require(result["status"] == "PASS" and result["tests_run"] == result["expected_tests"] == 4
                and result["counts"] == result["expected_counts"] == loaded["hia_native_authority_qualification"].PACKER_COUNTS
                and result["counts_match"] is True
                and all(result[k] == 0 for k in ("failures", "errors", "skipped", "expected_failures", "unexpected_successes")),
                "complete original packer/cache/checkout count domain differs")
        recheck()
        report["scope"]["original_four_packer_cache_checkout_tests_executed"] = True
        report.update(status="CURRENT_NATIVE_ORIGINAL_PACKER_CACHE_CHECKOUT_PASS", runtime_source=compiler.runtime_tuple,
            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, original_inputs=inputs,
            executable=pin(executable), manifest=pin(read(manifest)), scope_fixture=pin(read(scope_manifest)),
            complete_original_build_authority_function_ast_exact=True, complete_original_test_program_bytes_exact=True,
            complete_actual_current_compile_products=len(produced), synthetic_entropy_fixture=pin(fixture_image),
            source_relations={"builder": builder_relation, "original_build_declarations": build_relation,
                "sealed_loader": loader_relation, "qualification_profile": qualification_relation, "harness": harness_relation},
            process=process, result=result, original_inner_checkout_timeouts_unchanged=True,
            current_compile_provider="actual complete cold-admitted compiler; complete manifest inverse plus unchanged original receipt checks")
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        put(out / "QUALIFICATION.json", report)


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
    print(json.dumps({"status": result["status"], "scope": result["scope"], "counts": result["result"]["counts"]}), flush=True)
