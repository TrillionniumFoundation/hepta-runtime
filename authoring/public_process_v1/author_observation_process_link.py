#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the admitted private process parts to one native public translation unit.

The 82 image entries are read-only slots for the original HIA image packer.
The controller catalog is the exact embedded Runtime catalog, not an input
manifest's self-reported digest. All shared metadata users borrow one process
anchor from the process factory. The old public append graph is untouched.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

P = "authoring/public_process_v1/"
CATALOG = {"bytes": 233965, "sha256": "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"}
PUMP = {"bytes": 28694, "sha256": "521e18f1f521208699b4e746d868f30b812e6adfa670e305cdcb25e5540e3ffd"}
CANONICAL = {"bytes": 15061, "sha256": "deca6d609186edba299e868ccf94fb13fce208151cb743fa89cd6a3556a631e1"}
PARTS = {
    "controller_startup_native_bridge.S": (13191, "e1aa174c191e6b6cd495810283159eca3769b1373b74a8abca43c3537ccb852d"),
    "controller_startup_effect_native_bridge.S": (3867, "865019f866ea05bb65a58226c25d5910c7277fadddfc3b78a019c8d1dd72d52e"),
    "controller_startup_canonical_native_bridge.S": (4729, "970c0cbf306054933887e9e81ae8341036d97a2011f156e75eeb9702178622a9"),
    "controller_role_file_native_bridge.S": (5404, "33a772e8d25d8e4d216d6fcc0aa9852287e586e56b478af017669ce8acdf0cde"),
    "statx_metadata_native_bridge.S": (9498, "05bc2608466ac86c3ca547240eeaedc213f28d3c5a0d29270cedf49faf929f5e"),
    "statx_availability_native_bridge.S": (3783, "c35da90361e0658f5a53959f0b4aeea03d4a3a8770e10b75afd8e490f46bab1a"),
    "observation_audit_mkdir_native_bridge.S": (7072, "42c9f11b45fc512eb3e3b9f01ed192aceddc1685fe1ebeba6b1bda96a2761d83"),
    "record_io_native_bridge.S": (8806, "9d5bbdbe4876d2dedc6c25bcf64792a4d4c542918542555cde99f2ce5414f43a"),
    "controller_release_native_bridge.S": (12959, "7426ea4ad4c36b48a9a904b73a787fd73da152dd789a5ebd0049a070c2ff53e4"),
    "observation_prepare_native_bridge.S": (8202, "dc506e5efa443b73f9142d9b038a3a31c8fa3d8d72f0db817022f5e2a767a8cb"),
    "observation_capture_native_bridge.S": (5808, "cc773617815277536381f9e4110fbd2e825749ce520b0d36bc5620461e006b73"),
    "observation_status_helpers_native_bridge.S": (11901, "3532cd79922be6e53772a687e4118323c4ceddd0706207c9f356e4bfd5d4ddc3"),
    "helper_process_native_bridge.S": (36637, "d12878f46e2ff1db624b401ee84782e0dfcfe7681104aca9873e07300ba01d3e"),
    "observation_finish_native_bridge.S": (23089, "eba638ad99b1447fb2fe5fcd40fd64d97ca8087ff3cf7cdfd6bc565d000a583f"),
    "observation_status_owner_native_bridge.S": (36237, "7f303f5f89e8db5e85b0b26823da89893f85e78a95156253f339107c77c93e80"),
    "observation_native_operation_bridge.S": (27860, "9a02532ed52c491009e2ce0dc1c20098570aca55334c1fc7c0d8204fe6cdd7de"),
    "observation_direct_native_bridge.S": (6788, "cd01e730f066df7cab7e6e63db5a36bed1df8b9aad23dae1f60cc721e7f3e981"),
    "observation_preflight_native_bridge.S": (26380, "c5fe2570a2b531740c33c3fcb7602e6a916b585ff0585ebec6bd1ac1b966349d"),
    "observation_installed_config_bridge.S": (3102, "7893da7db125d245759448ef6ba35a240ddb0c90b62ff88212bf5c2e1c2b8808"),
    "observation_body_native_bridge.S": (23678, "02e1467ca1b7163fc7e43789cf5ed732a55444e441e4db7f83e4023deb1527be"),
    "observation_execution_native_bridge.S": (19948, "4edab17911e8c4ad2cf6eac6a863ee1d3d0ff6c4f15675fa44396c85555c6a52"),
    "observation_process_native_bridge.S": (30702, "934134f03f1c20dc389c09bd73eb340ebc9e38d43d2dde9269a67724da72da05"),
    "observation_legacy_read_native_bridge.S": (25733, "f6fb259b4e2023e2c1002653f0b7de84b7a59891e604351f0ce0020917af693c"),
    "observation_legacy_status_helpers_native_bridge.S": (32306, "c795a0dee1044c327130d6c0ba8bbbd55d6bcab38e0460e82cb7b3c146c0656d"),
    "observation_legacy_status_operation_native_bridge.S": (27107, "a9ebd6b90491f7e07824a36c6656af5aa6818e2826ae5d950869a28cc40c5ec2"),
    "observation_legacy_status_owner_native_bridge.S": (37263, "05428bb05927c946ddd06d85f1b5c71c3a9010d0601d56ec911b31af6d6070fa"),
}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def common_canonical_proof(pump, canonical, append):
    if identity(pump) != PUMP or identity(canonical) != CANONICAL:
        raise ValueError("The original startup common sources differ")
    old, new = pump.decode(), append.decode()
    # These exact helpers and macros are all the canonical adapter borrows.
    # Added append fields, locks and effects are outside this common subgraph.
    start, end = "jobs_audit_map:\n", ".global jobs_audit_create\n"
    a = old[old.index(start):old.index(end)]
    b = new[new.index(start):new.index(end)]
    if a != b or new.count(canonical.decode()) != 1:
        raise ValueError("Shared canonical/map/grow implementation differs")
    macros = {}
    for match in re.finditer(r"^\.macro ([^\n]+)\n.*?^\.endm\n", old, re.M | re.S):
        block = match[0]
        if new.count(block) != 1:
            raise ValueError("Shared original assembler macro differs")
        macros[match[1]] = identity(block.encode())
    if not macros:
        raise ValueError("Missing original common macros")
    original_equ = dict(re.findall(r"^\.equ ([A-Za-z_][A-Za-z_0-9]*),\s*([^\n]+)$", old, re.M))
    current_equ = dict(re.findall(r"^\.equ ([A-Za-z_][A-Za-z_0-9]*),\s*([^\n]+)$", new, re.M))
    if any(current_equ.get(name) != value for name, value in original_equ.items()):
        raise ValueError("Original common constants differ")
    return dict(original_pump=PUMP, original_canonical=CANONICAL,
        complete_common_helpers=identity(a.encode()), complete_common_macros=macros,
        original_constants=original_equ, complete_canonical_byte_equal=True,
        original_common_helpers_macros_constants_byte_equal=True)


def readonly_link_source(catalog):
    if identity(catalog) != CATALOG:
        raise ValueError("Runtime embedded controller catalog differs")
    source = r'''/* Generated read-only image slots and original controller catalog. */
.intel_syntax noprefix
.section .text
.global runtime_observation_link_images
.hidden runtime_observation_link_images
runtime_observation_link_images:
    test rdi,rdi
    jz .Lopl_invalid
    cmp rsi,82
    jne .Lopl_invalid
    lea rsi,[rip+observation_link_images]
    xor ecx,ecx
.Lopl_check:
    cmp qword ptr [rsi+rcx*8],0
    je .Lopl_invalid
    inc rcx
    cmp rcx,82
    jb .Lopl_check
    mov ecx,82
    cld
    rep movsq
    xor eax,eax
    ret
.Lopl_invalid:
    mov eax,0xffffffff
    ret
.global runtime_observation_link_catalog
.hidden runtime_observation_link_catalog
runtime_observation_link_catalog:
    test rdi,rdi
    jz .Lopl_no_catalog
    mov qword ptr [rdi],233965
    lea rax,[rip+observation_link_controller_catalog]
    ret
.Lopl_no_catalog:
    xor eax,eax
    ret
.balign 8
observation_link_images:
    .zero 656 /* 82 admitted image entries; written only by the native packer. */
observation_link_controller_catalog:
'''
    source += "".join("    .byte " + ",".join(str(value) for value in catalog[at:at + 32]) + "\n"
                      for at in range(0, len(catalog), 32))
    source += '.section .note.GNU-stack,"",@progbits\n'
    return source.encode()


def derive(namespace, append, worker, pump, canonical, parts, catalog, factory_projection):
    if set(parts) != set(PARTS):
        raise ValueError("Complete private native part set differs")
    for name, raw in parts.items():
        expected = PARTS[name]
        if identity(raw) != dict(bytes=expected[0], sha256=expected[1]):
            raise ValueError("Private native source differs: " + name)
    factory = factory_projection.verify(parts["observation_process_native_bridge.S"])
    common = common_canonical_proof(pump, canonical, append)
    new_append, new_worker, namespace_proof = namespace.derive(append, worker)
    name = "controller_startup_canonical_native_bridge.S"
    original = parts[name].decode()
    changed, counts = namespace.identifiers(original, namespace_proof["symbols"])
    expected_counts = {"jobs_audit_grow": 3, "jobs_audit_canonical_run": 1}
    if counts != expected_counts:
        raise ValueError("Unexpected startup canonical dependency")
    inverse = {v: k for k, v in namespace_proof["symbols"].items()}
    if namespace.identifiers(changed, inverse)[0] != original:
        raise ValueError("Complete startup canonical dependency inverse differs")
    att_name = "observation_legacy_status_helpers_native_bridge.S"
    att_original = parts[att_name]
    att_prefix = b".att_syntax prefix\n"
    att_suffix = b"\n.intel_syntax noprefix\n.text\n"
    att_derived = att_prefix + att_original + att_suffix
    if att_derived[len(att_prefix):-len(att_suffix)] != att_original:
        raise ValueError("Complete generated helper assembly inverse differs")
    result = [("observation_append_namespaced.S", new_append),
              ("observation_audit_worker_namespaced.S", new_worker)]
    for name, raw in parts.items():
        if name == "controller_startup_canonical_native_bridge.S":
            raw = changed.encode()
        elif name == att_name:
            raw = att_derived
        result.append((name, raw))
    result.append(("observation_process_link.S", readonly_link_source(catalog)))
    return result, dict(schema="hepta.runtime.observation-process-native-link.v3",
        input_parts={name: identity(raw) for name, raw in parts.items()},
        output_parts={name: identity(raw) for name, raw in result},
        append_namespace=namespace_proof, shared_canonical=common,
        canonical_dependency=dict(source=identity(original.encode()), derived=identity(changed.encode()),
            identifier_counts=counts, complete_source_inverse_exact=True),
        generated_helper_syntax=dict(source=identity(att_original), derived=identity(att_derived),
            prefix=att_prefix.decode(), suffix=att_suffix.decode(), complete_source_inverse_exact=True),
        controller_catalog=CATALOG, image_count=82, compatibility_factory=factory,
        same_process_metadata_anchor_required=True,
        public_route_qualified=False, whole_runtime_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "append", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location("process_append_namespace", root / (P + "observation_append_native_namespace.py"))
    namespace = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(namespace)
    spec = importlib.util.spec_from_file_location("legacy_process_projection", root / (P + "author_observation_legacy_process.py"))
    factory_projection = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(factory_projection)
    parts, proof = derive(namespace, args.append.read_bytes(),
        (root / (P + "observation_audit_worker_native_bridge.S")).read_bytes(),
        (root / "asm/jobs_audit_pump.S").read_bytes(),
        (root / "asm/jobs_audit_canonical.S").read_bytes(),
        {name: (root / (P + name)).read_bytes() for name in PARTS},
        (root / "src/mcp/hia_tool_catalog.json").read_bytes(), factory_projection)
    args.output.mkdir()
    for name, raw in parts:
        (args.output / name).write_bytes(raw)
    (args.output / "PROJECTION.json").write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(status="SOURCE_BOUND", native_parts=len(parts), images=82,
        public_route_qualified=False, whole_runtime_qualified=False)))


if __name__ == "__main__":
    main()
