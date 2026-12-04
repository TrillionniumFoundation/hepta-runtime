#!/usr/bin/env python3
"""Author the bounded Linux relay adapter and the HIA-only image packer."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
PINS = {
    "tools/hia_mcp_service_syscalls.S": (9246, "794187f787dd28b6231f1cc7a16340b6eb6c992aa8b0371238d9ef9494c767a2"),
    "tools/generate_hia_mcp_service.py": (7459, "54eec4c690e15723cdc0e5ec692e442e5b9b3eb911e1bdcda026b19ddacc5e55"),
    "tools/generate_hia_native_filter.py": (25090, "27f3987cf94d33fca43dbfd23948d78cf9f9448dc565bf487e30891672dbcb80"),
    "tools/generate_hia_elf_linker.py": (17342, "444e2073055450d3a60812cbc32f8a779e4b4226162a661c61ccecaff8753785"),
}
ADAPTER = "asm/public_hia_owner_relay.S"
HEADER = b"HHRLPK01"
ELF_IDENTITY = int.from_bytes(b"\x7fELF\x02\x01\x01", "little")
MAXIMUM_FLAT = 1 << 20
MAXIMUM_SERVICE = 16 << 20
MAXIMUM_OUTPUT = 20 << 20
ROLES = ("relay", "json", "service")
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda raw: {"bytes": len(raw), "sha256": SHA(raw)}
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def span(source, start, end):
    require(source.count(start) == 1 and source.count(end) == 1, "Retained adapter span is not unique.")
    first, last = source.index(start), source.index(end)
    require(first < last, "Retained adapter span order differs.")
    return source[first:last]


def adapter_source(retained):
    """Retain the original checked offset boundaries, removing unused operations."""
    require((len(retained), SHA(retained)) == PINS["tools/hia_mcp_service_syscalls.S"],
            "Complete original mechanical adapter differs.")
    old = retained.decode("ascii")
    arguments = span(old, "_start:\n", "environment_done:\n")
    require(arguments.count("2097152") == 2 and arguments.count("1048576") == 1,
            "Original environment layout anchors differ.")
    arguments = arguments.replace("2097152", "262144").replace("1048576", "524288")
    embedded = span(old, "environment_done:\n", "    lea rsi,[rip+.Lbridge_pin_data]\n")
    embedded = embedded.replace("mcp_service_bridge", "public_hia_owner_service")
    require(embedded.count("BRIDGE_IMAGE") == 1, "Original embedded image layout differs.")
    embedded = embedded.replace("BRIDGE_IMAGE", "SERVICE_IMAGE")
    call = span(old, "advance:\n", "    cmp QWORD PTR [r15+16],0\n")
    call += """    .byte 0xe8
.global public_hia_owner_relay_hole
public_hia_owner_relay_hole: .long 0
returned:
    mov eax,eax
    cmp eax,6
    je advance
    cmp eax,1
    je syscall_action
    cmp eax,2
    je relocate_action
    cmp eax,4
    je json_action
    jmp invalid
"""
    boundary = span(old, "syscall_action:\n", "json_action:\n")
    buffers = "json_action:\n    xor ebx,ebx\n" + span(
        old, "buffer_action:\n", "    cmp QWORD PTR [rsp+88],4\n")
    buffers += """    .byte 0xe8
.global public_hia_owner_json_hole
public_hia_owner_json_hole: .long 0
"""
    buffers += span(old, "buffer_return:\n", "sha_action:\n")
    invalid = span(old, "invalid:\n", ".global mcp_service_bridge_pin\n")
    prefix = """/* Mechanical Linux ABI for the source-bound HIA owner relay.
 * The HIA relay policy owns every request, child, descriptor and protocol state.
 * This adapter retains the original bounded argv/env and offset translations.
 */
.intel_syntax noprefix
.text
.global _start
.equ STATE_BYTES,167772160
.equ PLAN_BYTES,128
.equ SERVICE_IMAGE,150994944
"""
    result = prefix + arguments + embedded + call + boundary + buffers + invalid
    result += '.section .note.GNU-stack,"",@progbits\n'
    for name in ROLES:
        require(result.count("public_hia_owner_" + name + "_hole: .long 0") == 1,
                "Mechanical relay image hole differs: " + name)
    require(result.count("public_hia_owner_service_size_hole: .long 0") == 1,
            "Mechanical service size hole differs.")
    return result.encode("ascii")


def retained_fragments(retained):
    old = retained.decode("ascii")
    parts = {
        "syscall_and_relocate": ("syscall_action:\n", "json_action:\n"),
        "three_buffer_spans": ("buffer_action:\n", "    cmp QWORD PTR [rsp+88],4\n"),
        "native_call_result": ("buffer_return:\n", "sha_action:\n"),
        "invalid_exit": ("invalid:\n", ".global mcp_service_bridge_pin\n"),
    }
    return {name: {"start": start, "end": end, **PIN(span(old, start, end).encode("ascii"))}
            for name, (start, end) in parts.items()}


def template(runtime, retained):
    adapter = runtime / ADAPTER
    raw = adapter.read_bytes()
    require(raw == adapter_source(retained), "Complete relay adapter is not the declared mechanical reduction.")
    with tempfile.TemporaryDirectory(prefix="hia-owner-relay-author-") as temporary:
        directory = Path(temporary)
        obj, binary = directory / "adapter.o", directory / "adapter.bin"
        subprocess.run(["/usr/bin/as", "--64", str(adapter), "-o", str(obj)],
                       check=True, capture_output=True)
        subprocess.run(["/usr/bin/objcopy", "-O", "binary", "-j", ".text", str(obj), str(binary)],
                       check=True, capture_output=True)
        rows = [line.split() for line in subprocess.check_output(
            ["/usr/bin/nm", "-n", str(obj)], text=True).splitlines()]
        require(all(len(row) == 3 for row in rows), "Mechanical adapter symbol table differs.")
        symbols = {name: int(address, 16) for address, _, name in rows}
        require(symbols["_start"] == 0 and "R_X86_64" not in subprocess.check_output(
            ["/usr/bin/objdump", "-r", str(obj)], text=True),
            "Mechanical relay adapter retains a relocation.")
        code = binary.read_bytes()
    header = (b"\x7fELF\x02\x01\x01" + bytes(9)
              + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x4000b0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
              + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 0, 0, 4096)
              + struct.pack("<IIQQQQQQ", 0x6474e551, 6, 0, 0, 0, 0, 0, 16))
    require(len(header) == 176 and 0 < len(code) <= 65536, "Mechanical ELF template extent differs.")
    prefix = header + code
    holes = {name: 176 + symbols["public_hia_owner_" + name + "_hole"] for name in ROLES}
    holes["service_size"] = 176 + symbols["public_hia_owner_service_size_hole"]
    require(len(set(holes.values())) == 4 and all(
        176 <= offset <= len(prefix) - 4 and prefix[offset:offset + 4] == bytes(4)
        for offset in holes.values()), "Mechanical relocation holes differ.")
    require(all(prefix[holes[name] - 1] == 0xe8 for name in ("relay", "json"))
            and prefix[holes["service"] - 3:holes["service"]] == b"\x48\x8d\x35"
            and prefix[holes["service_size"] - 1] == 0xb9,
            "Mechanical relocation instructions differ.")
    return prefix, holes


def packer_source(prefix, holes, helpers):
    source = f"""def pack(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(s) < 32 or uint(s, 0, 8) != {int.from_bytes(HEADER, "little")}:
        return 4294967295
    relay = uint(s, 8, 8)
    json = uint(s, 16, 8)
    service = uint(s, 24, 8)
    if relay == 0 or relay > {MAXIMUM_FLAT} or json == 0 or json > {MAXIMUM_FLAT}:
        return 4294967295
    if service < 64 or service > {MAXIMUM_SERVICE}:
        return 4294967295
    payload = relay + json + service
    if length(s) != 32 + payload:
        return 4294967295
    image = 32 + relay + json
    if uint(s, image, 7) != {ELF_IDENTITY}:
        return 4294967295
    if uint(s, image + 16, 2) != 2 or uint(s, image + 18, 2) != 62 or uint(s, image + 20, 4) != 1:
        return 4294967295
    size = {len(prefix)} + payload
    if size > {MAXIMUM_OUTPUT} or length(o) < size:
        return 4294967294
"""
    literals = ""
    for bank, start in enumerate(range(0, len(prefix), 512)):
        source += f"    prefix_{bank}(o)\n"
        literals += f"\ndef prefix_{bank}(o:mutbuf) -> u64:\n"
        for at in range(start, min(start + 512, len(prefix)), 8):
            chunk = prefix[at:at + 8]
            literals += f"    write(o, {at}, {int.from_bytes(chunk, 'little')}, {len(chunk)})\n"
        literals += "    return 0\n"
    source += "    write(o, 96, size, 8)\n    write(o, 104, size, 8)\n"
    source += f"    target = {len(prefix)}\n"
    for index, name in enumerate(ROLES):
        offset = holes[name]
        source += f"    write(o, {offset}, target - {offset + 4}, 4)\n"
        source += f"    target = target + uint(s, {8 + index * 8}, 8)\n"
    source += f"    write(o, {holes['service_size']}, service, 4)\n"
    source += f"    copy_bytes(s, o, 32, {len(prefix)}, payload)\n    return size\n"
    return source + literals + helpers


def outputs(runtime, hepta):
    inputs = {}
    for name, expected in PINS.items():
        raw = (hepta / name).read_bytes()
        require((len(raw), SHA(raw)) == expected, "Complete retained packer author input differs: " + name)
        inputs["hepta/" + name] = PIN(raw)
    retained = (hepta / "tools/hia_mcp_service_syscalls.S").read_bytes()
    prefix, holes = template(runtime, retained)
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_mcp_service import document, LINK_SOURCE
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    helpers = LINK_SOURCE[LINK_SOURCE.index("\ndef uint("):]
    source = packer_source(prefix, holes, helpers)
    program = document(source, "runtime_public_hia_owner_relay_packer")
    require(not any(op["op"] in ("buffer.load.u64.le", "buffer.store.u64.le")
        for function in program["functions"] for block in function["blocks"] for op in block["ops"]),
        "Byte-oriented packer must not contain a v9 word operation.")
    program["schema"] = "hepta.hia.program.v8"
    raw = render_assembly(program).encode()
    require(assemble_program(raw).as_dict() == program, "Complete v8 packer HIA roundtrip differs.")
    functions = program["functions"]
    stats = {"functions": len(functions), "blocks": sum(len(f["blocks"]) for f in functions),
             "operations": sum(len(b["ops"]) for f in functions for b in f["blocks"]),
             "maximum_function_blocks": max(len(f["blocks"]) for f in functions),
             "maximum_block_parameters": max(len(b["params"]) for f in functions for b in f["blocks"])}
    require(stats["functions"] <= 128 and stats["blocks"] <= 1536 and stats["operations"] <= 8192
            and stats["maximum_function_blocks"] <= 256 and stats["maximum_block_parameters"] <= 16,
            "Original native compiler budget differs.")
    proof = {"schema": "hepta.runtime.public-hia-owner.relay-packer-author.v1",
        "source": PIN(raw), "author": PIN(Path(__file__).read_bytes()),
        "adapter": {"path": ADAPTER, **PIN((runtime / ADAPTER).read_bytes())},
        "template": {**PIN(prefix), "header_bytes": 176, "program_headers": 2,
                     "load_flags": 5, "stack_flags": 6, "holes": holes},
        "inputs": inputs, "retained_mechanical_fragments": retained_fragments(retained),
        "complete_adapter_reduction_reproduced": True, "whole_packer_source_roundtrip": True,
        "hia_schema": "hepta.hia.program.v8", "compiler_budgets": stats,
        "packet": {"magic": HEADER.decode(), "header_bytes": 32, "roles": list(ROLES),
                   "flat_minimum_bytes": 1, "flat_maximum_bytes": MAXIMUM_FLAT,
                   "service_minimum_bytes": 64, "service_maximum_bytes": MAXIMUM_SERVICE,
                   "maximum_output_bytes": MAXIMUM_OUTPUT, "exact_complete_packet_required": True,
                   "service_elf_class": 2, "service_elf_data": 1, "service_elf_type": 2,
                   "service_elf_machine": 62},
        "state_bytes": 160 << 20, "plan_bytes": 128,
        "service_image_offset": 144 << 20, "service_image_length_field": 120,
        "argument_count": 4, "argument_span_table_offset": 2048,
        "environment_offset": 262144, "environment_capacity": 524288,
        "environment_entries": 128, "environment_string_capacity": 8192,
        "environment_span_table_offset": 53248,
        "policy_actions": {"1": "six-argument syscall", "2": "state pointer relocation",
                           "4": "three-buffer JSON companion", "6": "advance HIA policy"},
        "hosted_packer_is_production_authority": False, "business_policy_in_adapter": False,
        "native_public_route_qualified": False, "actual_worker_execution_qualified": False}
    return {"native/public_hia_owner_relay_packer.hepta": raw,
            "native/public_hia_owner_relay_packer_composition.json": ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    rows = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in rows.items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
    print(json.dumps({name: PIN(raw) for name, raw in rows.items()}, sort_keys=True))


if __name__ == "__main__":
    main()
