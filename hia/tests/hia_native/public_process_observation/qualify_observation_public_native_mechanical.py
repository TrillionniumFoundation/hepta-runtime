#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Mechanical ABI and rejected-result gate for the new public request pair.

The actual four new methods are used verbatim; only the body and process
factory are test endpoints. This is not an installed/public graph gate.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import time
import traceback

WRAPPER = r'''
.global public_native_invoke
public_native_invoke:
    push r15
    mov r10,rdi
    mov rdi,rsi
    mov r15,rdx
    mov rsi,rcx
    mov rdx,r8
    cmp r10,0
    je 1f
    cmp r10,1
    je 2f
    cmp r10,2
    je 3f
    cmp r10,3
    jne 5f
    call runtime_observation_request_reset
    jmp 4f
1:  call runtime_observation_request_start
    jmp 4f
2:  call runtime_observation_request_poll
    jmp 4f
3:  call runtime_observation_request_drop
4:  pop r15
    ret
5:  mov rax,-22
    jmp 4b
.section .note.GNU-stack,"",@progbits
'''


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("projection", "original", "test", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.absolute()
    args.output.mkdir()
    files = {}
    commands = []
    started = time.monotonic()
    result = dict(schema="hepta.runtime.observation-public-mechanical.v1", status="FAIL",
        factory_and_body_are_test_stubs=True, actual_installed_configuration=False,
        public_route_qualified=False, whole_runtime_qualified=False)

    def capture(path):
        path = Path(path).resolve(strict=True)
        raw = path.read_bytes()
        if path in files and files[path] != raw:
            raise ValueError("Input or evidence changed: " + str(path))
        files[path] = raw
        return raw

    def run(label, command, limit):
        before = time.monotonic()
        value = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=limit, check=False)
        for suffix, raw in (("stdout", value.stdout), ("stderr", value.stderr)):
            path = args.output / (label + "." + suffix)
            path.write_bytes(raw)
            capture(path)
        row = dict(label=label, command=list(map(str, command)), timeout=limit,
            returncode=value.returncode, elapsed_seconds=time.monotonic()-before,
            stdout=pin(value.stdout), stderr=pin(value.stderr))
        commands.append(row)
        if value.returncode:
            raise ValueError((label, value.returncode, value.stderr.decode(errors="replace")))
        return value.stdout

    try:
        capture(__file__)
        projection_raw = capture(args.projection)
        original = capture(args.original)
        capture(args.test)
        selected = shutil.which("cc")
        if not selected:
            raise ValueError("No ordinary C compiler")
        actual_cc = Path(selected).resolve(strict=True)
        capture(actual_cc)
        spec = importlib.util.spec_from_file_location("observation_public_projection", args.projection)
        module = importlib.util.module_from_spec(spec)
        exec(compile(projection_raw, str(args.projection), "exec"), module.__dict__)
        complete, proof = module.derive(original)
        complete_path = args.output / "complete-observation-public.S"
        complete_path.write_bytes(complete)
        capture(complete_path)
        body = module.REQUESTS.encode()
        assert complete.count(body) == 1
        assert b".equ OBPUB_CONTEXT,512\n" in complete
        request_path = args.output / "actual-request-methods.S"
        request_path.write_bytes(b".intel_syntax noprefix\n.section .text\n.equ OBPUB_CONTEXT,512\n" + body + WRAPPER.encode())
        capture(request_path)
        proof_path = args.output / "PROJECTION.json"
        proof_path.write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
        capture(proof_path)
        # Capture every actual compiler dependency before compiling/running.
        dependency = args.output / "compiler-dependencies.d"
        run("dependencies", [str(actual_cc), "-M", "-MF", str(dependency), "-MT", "control",
            "-std=c11", str(args.test.resolve(strict=True))], 30)
        dep = capture(dependency).decode().replace("\\\n", " ")
        for name in shlex.split(dep.split(":", 1)[1]):
            capture(name)
        binary = args.output / "control"
        run("compile", [str(actual_cc), "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-Wl,-z,noexecstack", str(args.test.resolve(strict=True)), str(request_path), "-o", str(binary)], 30)
        capture(binary)
        response = json.loads(run("controls", [str(binary)], 30))
        assert response["status"] == "PASS" and response["factory_and_body_are_test_stubs"]
        assert response["controls"] >= 60 and not response["public_route_qualified"]
        assert Path(shutil.which("cc")).resolve(strict=True) == actual_cc
        for path, raw in tuple(files.items()):
            assert path.read_bytes() == raw, str(path)
        result.update(status="PASS", controls=response["controls"], actual_cc=str(actual_cc),
            actual_methods_byte_equal_to_complete_production_source=True,
            original_public_carrier_inverse_exact=proof["whole_previous_public_carrier_inverse_exact"],
            inputs={str(path): pin(raw) for path, raw in files.items()}, all_inputs_terminal_reread=True)
    except BaseException:
        result["traceback"] = traceback.format_exc()
        raise
    finally:
        result.update(commands=commands, elapsed_seconds=time.monotonic()-started)
        (args.output / "RESULT.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        print(json.dumps(dict(status=result["status"], controls=result.get("controls"),
            output=str(args.output))), flush=True)


if __name__ == "__main__":
    main()
