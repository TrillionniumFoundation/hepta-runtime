#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the complete retained request ownership pair for host processes.

The carrier moves physical mappings and the original caller future. Typed
parameters, installed configuration, argv, process data and result policy are
owned by the separately compiled HIA modules.
"""
from pathlib import Path
import argparse
import hashlib
import json


PINS = {
    "scripts/runtime_mcp_task_health.S": {
        "bytes": 10977, "sha256": "1f2a2c5c160141cb630f48d16ee91edd981d9eabadba1f6be0a7b8a972834062"},
    "scripts/runtime_mcp_health_bridge.S": {
        "bytes": 5139, "sha256": "ce47c7fda1c916fbb14d9365367ec6455ffc2a870eca7f03cab0a6c623e99faa"},
    "asm/public_host_processes_ssh.S": {
        "bytes": 14891, "sha256": "f3f85329ffde3d701f7e01a81cba89d1ee53e8ea5470cdc99c9c7e46a2c8dff5"},
}
MASK = (1 << 62) | (1 << 63)
OUTPUT = 1 << 62
CLEAR = ((1 << 64) - 1) ^ MASK


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def derive(root):
    files, relations = {}, {}
    for source, pin in PINS.items():
        original = (root / source).read_bytes()
        assert identity(original) == pin, ("complete retained input differs", source)
        current, changes = original.decode(), []

        def replace(old, new, count=None):
            nonlocal current
            actual = current.count(old)
            assert actual and (count is None or actual == count), (source, old, actual, count)
            current = current.replace(old, new)
            changes.append({"before": old, "after": new, "count": actual})

        if source.endswith("public_host_processes_ssh.S"):
            name = "public_host_processes_ssh.S"
        else:
            for old, new in (("runtime_health_", "runtime_host_processes_"),
                             ("pump_health_", "pump_host_processes_"),
                             ("pump_resume_health", "pump_resume_host_processes"),
                             ("pump_service_health", "pump_service_host_processes"),
                             ("pump_close_health", "pump_close_host_processes"),
                             ("PN_H_", "PN_HP_"), ("PM_HEALTH_HUB", "PM_HOST_PROCESSES_HUB"),
                             ("ph_", "php_task_"), ("hhp_", "hpp_bridge_")):
                if old in current:
                    replace(old, new)
            for old, new in (("83*", "126*"), ("84*", "127*"),
                             ("],83\n", "],126\n"), ("],84\n", "],127\n"),
                             ("[r15+496]", "[r15+RG_HOST_PROCESSES_CELL]"),
                             ("PH_MASK", "PHP_MASK"), ("PH_OUTPUT", "PHP_OUTPUT")):
                if old in current:
                    replace(old, new)
            for field in ("WORK", "OUTPUT"):
                for old, new in ((19, 62), (20, 63)):
                    token = f"[r15+RG_{field}_HIGH],{old}"
                    if token in current:
                        replace(token, f"[r15+RG_{field}_HIGH],{new}")
            if source.endswith("task_health.S"):
                replace(".equ PHP_MASK,1572864", f".equ PHP_MASK,{MASK}", 1)
                replace(".equ PHP_OUTPUT,524288", f".equ PHP_OUTPUT,{OUTPUT}", 1)
                replace("    and eax,PHP_MASK\n", "    mov rdx,PHP_MASK\n    and rax,rdx\n")
                replace("    cmp eax,PHP_MASK\n", "    cmp rax,rdx\n")
                replace("    cmp eax,PHP_OUTPUT\n", "    mov rdx,PHP_OUTPUT\n    cmp rax,rdx\n")
                for field in ("WORK", "OUTPUT"):
                    replace(f"    and qword ptr [r15+RG_{field}_HIGH],-1572865\n",
                            f"    mov rax,{CLEAR}\n    and qword ptr [r15+RG_{field}_HIGH],rax\n")
                for field, mask in (("WORKMAP", "PHP_MASK"), ("OUTMAP", "PHP_OUTPUT")):
                    replace(f"    cmp qword ptr [rbp+PN_HP_{field}],{mask}\n",
                            f"    mov rax,{mask}\n    cmp qword ptr [rbp+PN_HP_{field}],rax\n")
                for field, mask in (("WORK", "PHP_MASK"), ("OUTPUT", "PHP_OUTPUT")):
                    replace(f"    or qword ptr [r15+RG_{field}_HIGH],{mask}\n",
                            f"    mov rax,{mask}\n    or qword ptr [r15+RG_{field}_HIGH],rax\n")
                replace("mov qword ptr [rbp+PN_KIND],8", "mov qword ptr [rbp+PN_KIND],12", 1)
                name = "runtime_mcp_task_host_processes_v1.S"
            else:
                replace("    mov rax,[r15]\n    mov rsi,[rax+127*8]\n    xor edx,edx\n"
                        "    mov rcx,[rax+86*8]\n    xor r8d,r8d\n    call runtime_host_processes_hub_create\n",
                        "    mov rax,[r15]\n    mov rsi,[rax+127*8]\n    mov rdx,[rax+79*8]\n"
                        "    mov rcx,[rax+137*8]\n    mov r8,[rax+141*8]\n"
                        "    call runtime_host_processes_hub_create\n", 1)
                replace("    cmp rcx,128\n    jb hpp_bridge_invalid_active\n",
                        "    cmp rcx,64\n    jb hpp_bridge_invalid_active\n", 1)
                replace("    mov eax,128\n    mov [rbx+48],rax\n",
                        "    mov eax,64\n    mov [rbx+48],rax\n", 1)
                name = "runtime_mcp_host_processes_bridge_v1.S"
        inverse = current
        for change in reversed(changes):
            assert inverse.count(change["after"]) == change["count"], (source, change)
            inverse = inverse.replace(change["after"], change["before"])
        assert inverse.encode() == original, "whole original boundary inverse differs"
        files[name] = current.encode()
        relations[name] = {"original_path": source, "original": identity(original),
                           "source": identity(files[name]), "transforms": changes,
                           "whole_original_source_inverse_exact": True}
    proof = {
        "schema": "hepta.runtime.public-host-processes.async-relocation.v1",
        "files": relations, "pair": [126, 127], "ownership_bits": [62, 63],
        "bootstrap_slot": 79, "wire_slot": 137, "helper_bundle_slot": 141,
        "borrowed_request_remains_in_detached_gateway_mapping": True,
        "capture_context_bytes": 4096, "capture_result_header_bytes": 64,
        "retains_original_drop_release_shutdown_and_join": True,
        "current_unix_master_transport_qualified": False,
        "public_route_qualified": False, "production_activated": False,
        "author": identity(Path(__file__).read_bytes()),
    }
    files["async_composition.json"] = (json.dumps(proof, sort_keys=True, indent=2) + "\n").encode()
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    files = derive(args.runtime.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: identity(raw) for name, raw in files.items()}, sort_keys=True))
