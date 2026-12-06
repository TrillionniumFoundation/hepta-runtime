#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Cold-compiled HIA versus complete original pool SSH argument/effective methods."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import traceback
from types import ModuleType

SUPPORT_PIN = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
PREFLIGHT_PIN = "3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99"
FILES = {"pool_ssh_policy.pseudo", "author_pool_ssh_policy.py", "pool_ssh_original.py",
    "pool_ssh_original_driver.rs", "pool_ssh_cases.py", "qualify_pool_ssh_policy.py"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "runtime", "hepta", "cold", "support", "original-build-support", "rust-std", "authored", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    for name in ("source", "runtime", "hepta", "cold", "support", "original_build_support", "rust_std", "authored"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700)
    tmp = a.output / "tmp"; tmp.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(tmp)
    support_raw = a.support.read_bytes()
    assert digest(support_raw) == SUPPORT_PIN
    support = ModuleType("pool_ssh_original_custody")
    support.__file__ = str(a.support)
    exec(compile(support_raw, str(a.support), "exec", dont_inherit=True), support.__dict__)
    guard = support.Guard()
    commands = support.Commands(a.output, guard)
    report = dict(schema="hepta.runtime.pool-ssh-policy-qualification.v1", status="FAIL",
        actual_ssh_capture_qualified=False, actual_profile_capability_qualified=False,
        public_pool_qualified=False, public_route_qualified=False, whole_runtime_qualified=False,
        capture_response_is_explicit_controlled_transport=True)
    compiler = None
    images = {}
    start = time.monotonic()
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(Path(__file__))
        guard.capture(a.support)
        guard.capture(Path(sys.executable).resolve(strict=True))
        assert {x.name for x in a.source.iterdir()} == FILES
        guard.tree(a.source)
        preflight_path = a.runtime / "tests/hia_native/public_process_observation/preflight_native_support.py"
        preflight_raw = guard.capture(preflight_path)
        assert digest(preflight_raw) == PREFLIGHT_PIN
        preflight = support.module("pool_ssh_existing_preflight", preflight_path, preflight_raw)
        closure = preflight.python_closure(a.runtime, [a.runtime / "scripts/public_hia_service_compiler.py"], guard)
        scope, loader_proof = preflight.loader(a.runtime, guard)
        guard.capture(a.runtime / "scripts/hia_native_loader.py")
        author = support.module("pool_ssh_author", a.source / "author_pool_ssh_policy.py",
            guard.capture(a.source / "author_pool_ssh_policy.py"))
        for name, sha in author.PINS.items():
            assert digest(guard.capture(a.runtime / name)) == sha, name
        expected = {author.PREFIX + suffix for suffix in (".hepta", ".pseudo", "_composition.json")}
        assert {x.name for x in a.authored.iterdir()} == expected
        guard.tree(a.authored)
        compiler_module = support.module("pool_ssh_current_compiler", a.runtime / "scripts/public_hia_service_compiler.py",
            guard.capture(a.runtime / "scripts/public_hia_service_compiler.py"))
        native = a.output / "native"; native.mkdir()
        compiler = compiler_module.CurrentServiceCompiler(a.runtime, a.hepta, a.cold, native)
        first = author.derive(a.runtime, a.hepta)
        second = author.derive(a.runtime, a.hepta)
        assert first == second
        authored = a.output / "authored"; authored.mkdir()
        for suffix, raw in zip((".hepta", "_composition.json", ".pseudo"), first, strict=True):
            path = authored / (author.PREFIX + suffix)
            path.write_bytes(raw)
            assert guard.capture(path) == guard.capture(a.authored / path.name)
        source = authored / (author.PREFIX + ".hepta")
        manifest = compiler.compile("pool-ssh-policy", source)
        manifest_raw = guard.capture(manifest)
        meta = json.loads(manifest_raw)
        image_path = manifest.parent / meta["image"]
        image_bytes = guard.capture(image_path)
        assert guard.capture(manifest.parent / meta["source"]) == first[0]
        assert meta["source_sha256"] == digest(first[0]) and meta["image_sha256"] == digest(image_bytes)
        assert json.loads(guard.capture(manifest.parent / "build.json"))["compiler_dependency"] == compiler.identity
        guard.tree(manifest.parent)
        construction = dict(schema="hepta.runtime.pool-ssh-policy-construction.v1", status="PASS", public_route_qualified=False,
            compiler_admission=support.pin(guard.capture(native / "COMPILER_ADMISSION.json")),
            components={"policy": dict(source=support.pin(first[0]), source_path=str(source),
                manifest=str(manifest.relative_to(native)), manifest_identity=support.pin(manifest_raw),
                image_identity=support.pin(image_bytes))})
        support.write(native / "CONSTRUCTION.json", construction)
        guard.capture(native / "CONSTRUCTION.json")
        compiler._recheck()
        guard.recheck()
        images = scope["load_images"](a.runtime, native)
        assert set(images) == {"policy"}
        image = images["policy"]
        assert ctypes.string_at(image._address, image._size) == image_bytes
        case_module = support.module("pool_ssh_cases", a.source / "pool_ssh_cases.py", guard.capture(a.source / "pool_ssh_cases.py"))
        original = support.module("pool_ssh_original", a.source / "pool_ssh_original.py", guard.capture(a.source / "pool_ssh_original.py"))
        binary, original_proof = original.build(a, guard, commands, support)
        cases = case_module.cases()
        input_bytes = b"".join(json.dumps(c, ensure_ascii=True, separators=(",", ":")).encode() + b"\n" for c in cases)
        raw_original = commands.run("full-original-pool-methods", [binary], body=input_bytes, timeout=30)
        observed = [json.loads(line) for line in raw_original.splitlines()]
        assert len(observed) == len(cases)
        Guarded = scope["Guarded"]
        calls = 0
        def call(wire, capacity=65536, workspace=1280):
            nonlocal calls
            with Guarded(capacity) as out, Guarded(workspace) as work:
                if capacity:ctypes.memset(out.address, 0xA5, capacity)
                if workspace:ctypes.memset(work.address, 0x5A, workspace)
                value = scope["native_call"](image, wire, out, work)
                calls += 1
                assert isinstance(value, int) and 0 <= value <= 0xffffffff
                return value, out.read(capacity)
        rows = []
        for ordinal, (case, expected_row) in enumerate(zip(cases, observed, strict=True)):
            assert expected_row["id"] == case["id"]
            wire = case_module.wire(case)
            used, output = call(wire)
            assert 64 <= used < 0xffff0000 and used <= len(output), (case["id"], hex(used))
            answer = output[:used]
            actual = case_module.decode(answer)
            assert actual == {k: expected_row[k] for k in ("ok", "value", "error")}, (case["id"], actual, expected_row)
            assert output[used:] == b"\xA5" * (len(output)-used), case["id"]
            exact_used, exact = call(wire, used)
            assert exact_used == used and exact == answer
            short_used, short = call(wire, used-1)
            assert short_used == 0xfffffffe and short == b"\xA5" * (used-1)
            traced = expected_row["calls"]
            if case["op"] == 0 or case["host"] not in case["hosts"]:
                assert traced == []
            else:
                assert len(traced) == 1
                invocation = traced[0]
                assert invocation["stdin"] == [] and invocation["deadline_same"] and invocation["same_stop"] and invocation["leases"] == 0
                argument_case = dict(case, op=0, stdout=[], stderr=[], status=0, effective=True)
                argv_used, argv_raw = call(case_module.wire(argument_case))
                assert 64 <= argv_used < 0xffff0000
                assert case_module.decode(argv_raw[:argv_used])["value"] == invocation["arguments"]
            rows.append(dict(id=case["id"], wire=support.pin(wire), original=expected_row,
                native=actual, native_response=commands.evidence(f"native-{ordinal:04d}.response", answer),
                exact_output=True, one_short_output=True, unchanged_output_suffix=True))
        raw_controls = []
        base = case_module.baseline(0); base["stdout"] = case_module.output(case_module.effective_fields(base))
        valid = case_module.wire(base)
        malformed = [("input-size-"+str(n), valid[:n]) for n in (0,1,7,8,31,63,95,len(valid)-1)]
        for at, value in ((0,0),(8,2),(16,2),(24,2),(32,0),(32,255),(32,(1<<64)-1),
                (40,(1<<64)-1),(48,(1<<64)-1),(56,(1<<64)-1),(64,(1<<64)-1),(72,2),(80,1),(88,1),
                (96,0),(104,1),(112,1),(120,3),(128,0),(128,4097),(136,0),(144,0),(152,0),(288,1)):
            raw = bytearray(valid);struct.pack_into("<Q", raw, at, value)
            malformed.append((f"field-{at}-{value}", bytes(raw)))
        for at in range(296,352,8):
            raw=bytearray(valid);struct.pack_into("<Q",raw,at,1);malformed.append((f"profile-reserved-{at}",bytes(raw)))
        malformed.extend((("extra-input",valid+b"x"),("effective-mode-disabled",valid[:24]+struct.pack("<Q",0)+valid[32:])))
        for label, wire in malformed:
            used, output=call(wire)
            assert used==0xffffffff and output==b"\xA5"*len(output),(label,hex(used))
            raw_controls.append(dict(id=label,returned=used,wire=support.pin(wire),output_untouched=True))
        for workspace in (0,1,1279):
            used,output=call(valid,workspace=workspace)
            assert used==0xfffffffe and output==b"\xA5"*len(output)
            raw_controls.append(dict(id="workspace-"+str(workspace),returned=used,output_untouched=True))
        for capacity in (0,1,7,31,63):
            used,output=call(valid,capacity=capacity)
            assert used==0xfffffffe and output==b"\xA5"*len(output)
            raw_controls.append(dict(id="output-"+str(capacity),returned=used,output_untouched=True))
        assert ctypes.string_at(image._address,image._size)==image_bytes
        compiler._recheck()
        support.write(a.output/"COMMANDS.json",commands.rows)
        assert json.loads(guard.capture(a.output/"COMMANDS.json"))==commands.rows
        loaded=[]
        for name,module in tuple(sys.modules.items()):
            filename=getattr(module,"__file__",None)
            if filename and Path(filename).is_file():
                path=Path(filename).resolve(strict=True)
                if path.is_relative_to(a.runtime) or path.is_relative_to(a.source):
                    assert path in guard.files,("unbound actual runtime module",name,str(path))
                    loaded.append(dict(name=name,path=str(path),identity=support.pin(guard.capture(path))))
        guard.recheck()
        report.update(status="PASS", cases=rows, comparisons=len(rows), raw_controls=raw_controls,
            raw_control_count=len(raw_controls), actual_native_calls=calls,
            original=original_proof, original_complete_method_body_compare=True,
            complete_original_capture_argument_and_deadline_identity_observed=True,
            construction=construction, compiler_admission=construction["compiler_admission"],
            normal_author_regeneration_twice_byte_exact=True, selected_original_loader=loader_proof,
            runtime_import_closure=closure, actual_loaded_runtime_modules=loaded,
            actual_image_before_after_exact=True, qualification_inputs=guard.identities(),
            all_inputs_terminal_reread=True, private_Profile_view_UTF8_socket_domain=True,
            actual_system_library_lines_and_UTF8_used=True)
    except BaseException:
        report["traceback"]=traceback.format_exc()
        if commands.rows:report["commands_completed"]=commands.rows
        raise
    finally:
        for image in images.values():image.close()
        report["elapsed_seconds"]=time.monotonic()-start
        support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],comparisons=report.get("comparisons"),
            raw_controls=report.get("raw_control_count"),elapsed_seconds=report["elapsed_seconds"])),flush=True)


if __name__=="__main__":
    main()
