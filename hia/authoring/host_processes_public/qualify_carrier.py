#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the exact native target table and carrier result ABI fragments.

This is an isolated mechanical-carrier qualification. It does not qualify
installed configuration, SSH master ownership or the complete public process.
"""
from pathlib import Path
import argparse
import ctypes
import hashlib
import json
import re
import struct
import subprocess


PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
MAX = (1 << 64) - 1
Q = lambda *words: struct.pack("<" + "Q" * len(words), *words)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "prior", "current", "composition", "policy_report", "output"):
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    prior, current = args.prior.read_bytes(), args.current.read_bytes()
    proof = json.loads(args.composition.read_bytes())
    assert proof["baseline"] == PIN(prior) and proof["assembled_source"] == PIN(current)
    assert proof["whole_previous_public_prefix_inverse_exact"] is True
    report = {"schema": "hepta.runtime.public-host-processes.carrier-execution.v1",
              "status": "RUNNING", "inputs": {"prior": PIN(prior), "current": PIN(current),
                "composition": PIN(args.composition.read_bytes()),
                "policy_report": PIN(args.policy_report.read_bytes()),
                "observer": PIN(Path(__file__).read_bytes())},
              "isolated_mechanical_carrier_only": True, "public_route_qualified": False,
              "whole_runtime_replaced": False, "cases": [], "processes": []}

    def save():
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    def execute(command):
        result = subprocess.run(command, capture_output=True, timeout=60)
        report["processes"].append({"command": command, "returncode": result.returncode,
                                    "stdout": PIN(result.stdout), "stderr": PIN(result.stderr)})
        assert result.returncode == 0, (command, result.stderr.decode(errors="replace"))

    def build(label, text):
        source, obj, library = (out / (label + suffix) for suffix in (".S", ".o", ".so"))
        source.write_text(".intel_syntax noprefix\n.section .text\n" + text +
                          '\n.section .note.GNU-stack,"",@progbits\n')
        execute(["as", "--64", "-o", str(obj), str(source)])
        execute(["ld", "-shared", "-Bsymbolic", "--no-undefined", "--fatal-warnings",
                 "--build-id=none", "-z", "noexecstack", "-o", str(library), str(obj)])
        return ctypes.CDLL(str(library))

    def target_source(raw):
        text = raw.decode()
        start = text.index("runtime_grow_target:\n")
        end = text.index("    ret\n", text.index("runtime_grow_target_invalid:\n", start)) + len("    ret\n")
        body = text[start:end]
        labels = sorted(set(re.findall(r"\[rip \+ (runtime_grow_[a-z_]+targets)(?: - 1)?\]", body)))
        data = []
        for name in labels:
            pattern = re.escape(name) + r":\n((?:[ \t]+\.byte [^\n]+\n)+)"
            found = re.findall(pattern, text)
            assert len(found) == 1, name
            data.append(name + ":\n" + found[0])
        return ".global runtime_grow_target\n" + body + "\n.section .rodata\n" + "".join(data)

    def record(name, **detail):
        report["cases"].append({"name": name, "passed": True, **detail})

    save()
    try:
        execute(["as", "--64", "-o", str(out / "complete-prefix.o"), str(args.current)])
        libraries = [build(name, target_source(raw)) for name, raw in (("prior-targets", prior), ("current-targets", current))]
        targets = [library.runtime_grow_target for library in libraries]
        for target in targets:
            target.argtypes, target.restype = [ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64
        comparisons, changes = 0, []
        for owner in range(144):
            for child in range(65):
                before, after = [target(owner, child) for target in targets]
                expected = before
                if owner == 18 and child in (42, 43, 44):
                    expected = {42: 0, 43: 0, 44: 126}[child]
                elif owner == 126:
                    expected = [135, 11, 136, 127, 138][child] if child < 5 else MAX
                elif owner == 138:
                    expected = [81, 10, 140, 139][child] if child < 4 else MAX
                assert after == expected, (owner, child, before, after, expected)
                if before != after:
                    changes.append({"owner": owner, "child": child, "before": before, "after": after})
                comparisons += 1
        for owner in (144, 255, 1 << 32, MAX):
            for child in (0, 44, 1 << 32, MAX):
                assert targets[0](owner, child) == targets[1](owner, child)
                comparisons += 1
        record("actual-native-target-table", comparisons=comparisons, changed_entries=changes,
               only_new_host_routes_and_reserved_selectors_changed=True)
        text = current.decode()
        start = text.index("runtime_grow_host_processes_params_result:\n")
        end = text.index("runtime_grow_process_list_params_result:\n", start)
        fragment = text[start:end]
        wrapper = """.global qualify_params
qualify_params:
    mov r10d,0
    jmp qualify_common
.global qualify_message
qualify_message:
    mov r10d,1
qualify_common:
    push rbx
    push r13
    sub rsp,56
    mov rax,rdi
    mov r13,rsi
    mov rbx,rsp
    mov [rbx+40],rdx
    test r10d,r10d
    jnz runtime_grow_host_processes_message_result
    jmp runtime_grow_host_processes_params_result
runtime_grow_bad:
    mov eax,0xffffffff
    jmp qualify_done
runtime_grow_resource:
    mov eax,0xfffffffc
    jmp qualify_done
runtime_grow_resize_requested:
    mov eax,0xffffffd0
    jmp qualify_done
runtime_grow_extent_ready:
    cmp rax,[rbx+40]
    ja runtime_grow_bad
qualify_done:
    add rsp,56
    pop r13
    pop rbx
    ret
"""
        classifier = build("result-classifiers", wrapper + fragment)
        for name in ("qualify_params", "qualify_message"):
            fn = getattr(classifier, name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
            fn.restype = ctypes.c_uint64

        def classify(name, code, raw, capacity=None):
            data = ctypes.create_string_buffer(raw)
            return getattr(classifier, name)(code, data, len(raw) if capacity is None else capacity)

        policies = json.loads(args.policy_report.read_bytes())
        assert policies["status"] == "NATIVE_POLICY_PASS"
        typed = [bytes.fromhex(row["output_hex"]) for row in policies["cases"] if row["name"].startswith("typed-valid-")]
        assert len(typed) == 7
        for i, raw in enumerate(typed):
            assert classify("qualify_params", 256, raw) == len(raw)
            record("actual-native-parameter-result-" + str(i), result=PIN(raw))
        for offset in (0, 16, 40, 48, 64, 88, 248):
            raw = bytearray(typed[0]); raw[offset] ^= 1
            assert classify("qualify_params", 256, bytes(raw)) == 0xFFFFFFFF
            record("parameter-reserved-field-refusal-" + str(offset))
        for code, cap in ((255, len(typed[0])), (256, 255)):
            assert classify("qualify_params", code, typed[0], cap) == 0xFFFFFFFF
            record("parameter-code-capacity-refusal-" + str(code) + "-" + str(cap))
        evidence = root / "tests/hia_native/host_processes_linux/evidence"
        for name in ("success", "empty", "timeout"):
            raw = (evidence / ("ai395-result-capture-v1-" + name + "-result.bin")).read_bytes()
            assert classify("qualify_message", len(raw), raw) == len(raw)
            record("actual-native-message-" + name, result=PIN(raw))
            for offset in (0, 16, 24):
                damaged = bytearray(raw); damaged[offset] ^= 1
                assert classify("qualify_message", len(raw), bytes(damaged)) == 0xFFFFFFFF
                record("message-field-refusal-" + name + "-" + str(offset))
        # The successful pretty child is raw JSON. It must use the retained
        # generic byte-span classifier, never the HRCFGM01 classifier above.
        assert "cmp ebp, 140\n    je runtime_grow_host_processes_message_result" not in text
        record("pretty-child-retains-raw-byte-extent")
        report.update(status="NATIVE_CARRIER_PASS", native_target_comparisons=comparisons)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save()
    print(json.dumps({"status": report["status"], "cases": len(report["cases"]),
                      "native_target_comparisons": comparisons, "output": str(out)}))


if __name__ == "__main__":
    main()
