#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Append the host-process owner to the complete current public carrier.

Every previous byte is recoverable through the recorded inverse. The native
request owner keeps the original SSH future alive while its HIA gateway and
borrowed input mappings are detached from the shared engine.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re
import types


BASE = {"bytes": 1121168,
        "sha256": "6560f4906e7163c5f83a3d355107f5b681cdb46eb2e4110ea665d02abdff7e9f"}
HERE = "authoring/host_processes_public"


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


TYPED = """runtime_grow_host_processes_params_result:
    cmp eax,256
    jne runtime_grow_bad
    cmp qword ptr [rbx+40],256
    jb runtime_grow_bad
    mov rdx,0x3130305252505048 /* HPPRR001 */
    cmp [r13],rdx
    jne runtime_grow_bad
    cmp qword ptr [r13+16],1
    jne runtime_grow_bad
    mov rdx,[r13+40]
    or rdx,[r13+48]
    or rdx,[r13+64]
    mov ecx,88
runtime_grow_host_processes_params_reserved:
    or rdx,[r13+rcx]
    add ecx,8
    cmp ecx,256
    jb runtime_grow_host_processes_params_reserved
    test rdx,rdx
    jnz runtime_grow_bad
    mov rax,[r13+8]
    cmp rax,4
    ja runtime_grow_bad
    test rax,rax
    jz runtime_grow_host_processes_params_success
    mov rdx,[r13+24]
    or rdx,[r13+32]
    or rdx,[r13+56]
    jnz runtime_grow_bad
    cmp rax,1
    je runtime_grow_host_processes_params_error
    cmp qword ptr [r13+72],0
    jne runtime_grow_bad
    cmp rax,4
    je runtime_grow_resource
    mov rdx,[r13+80]
    lea rsi,[rax-1]
    jmp runtime_grow_resize_requested
runtime_grow_host_processes_params_error:
    cmp qword ptr [r13+80],0
    jne runtime_grow_bad
    mov rax,[r13+72]
    jmp runtime_grow_host_processes_params_extent
runtime_grow_host_processes_params_success:
    mov rdx,[r13+72]
    or rdx,[r13+80]
    jnz runtime_grow_bad
    mov rax,[r13+56]
runtime_grow_host_processes_params_extent:
    add rax,256
    jc runtime_grow_bad
    jmp runtime_grow_extent_ready

/* These HIA children return the full HRCFGM01 extent, unlike the gateway. */
runtime_grow_host_processes_message_result:
    cmp eax,32
    jb runtime_grow_bad
    cmp qword ptr [rbx+40],32
    jb runtime_grow_bad
    mov rdx,0x31304d4746435248
    cmp [r13],rdx
    jne runtime_grow_bad
    cmp qword ptr [r13+8],2
    ja runtime_grow_bad
    cmp qword ptr [r13+16],0
    jne runtime_grow_bad
    mov rdx,rax
    sub rdx,32
    cmp [r13+24],rdx
    jne runtime_grow_bad
    jmp runtime_grow_extent_ready

"""


def derive(root, base):
    root = Path(root).resolve(strict=True)
    assert identity(base) == BASE, "complete current public prefix differs"
    original, current, edits = base.decode(), base.decode(), []

    def replace(old, new):
        nonlocal current
        assert current.count(old) == 1, (old, current.count(old))
        current = current.replace(old, new, 1)
        edits.append((old, new))

    replace(".equ RG_SLOTS, 135\n", ".equ RG_SLOTS, 142\n")
    replace(".equ RG_SERVICE_CELL,28704\n", ".equ RG_SERVICE_CELL,28704\n"
            ".equ RG_HOST_PROCESSES_CELL,28712\n")
    replace("    .zero 1080 /* 135 fixed slots, with request-owned native process inventory. */",
            "    .zero 1136 /* 142 fixed slots, including the owned host-process pair. */")
    replace(".equ PM_SERVICE_HUB,1248\n", ".equ PM_SERVICE_HUB,1248\n"
            ".equ PM_HOST_PROCESSES_HUB,1256\n"
            ".equiv PN_HP_ACTIVE,4096\n.equiv PN_HP_DESCRIPTORS,4128\n"
            ".equiv PN_HP_CONTINUATIONS,4256\n.equiv PN_HP_CONTEXT,4384\n"
            ".equiv PN_HP_WORKMAP,4392\n.equiv PN_HP_OUTMAP,4400\n")
    # One guard page remains immediately after the complete node allocation.
    replace("    cmp qword ptr [r12+PM_BARRIER],0\n    jne public_span_fail\n"
            "    mov edi,4096\n    call view_allocate_flat\n",
            "    cmp qword ptr [r12+PM_BARRIER],0\n    jne public_span_fail\n"
            "    mov edi,8192\n    call view_allocate_flat\n")
    replace("    mov rdi,rbp\n    mov esi,8192\n    mov eax,11\n    syscall\n",
            "    mov rdi,rbp\n    mov esi,12288\n    mov eax,11\n    syscall\n")
    replace("    mov [r15 + RG_SERVICE_CELL], rdi\n",
            "    mov [r15 + RG_SERVICE_CELL], rdi\n"
            "    lea rdi, [r12 + PM_HOST_PROCESSES_HUB]\n"
            "    mov [r15 + RG_HOST_PROCESSES_CELL], rdi\n")
    anchor = "    or rax, [r15 + RG_SERVICE_CELL] /* The process service query cell must be detached. */\n"
    replace(anchor, anchor + "    or rax, [r15 + RG_HOST_PROCESSES_CELL] /* The process host-query cell must be detached. */\n")
    anchor = "    call runtime_process_list_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n"
    replace(anchor, anchor + "    call runtime_host_processes_public_destroy\n"
            "    test rax, rax\n    jnz runtime_grow_destroy_done\n")
    for suffix in ("body_dispatch", "resume_service_body"):
        if suffix == "body_dispatch":
            old = "    cmp ebp, 129\n    je runtime_grow_process_list_body_dispatch\n"
            new = "    cmp ebp, 127\n    je runtime_grow_host_processes_body_dispatch\n" + old
        else:
            old = "    cmp ebp, 129\n    je runtime_grow_resume_process_list_body\n"
            new = "    cmp ebp, 127\n    je runtime_grow_resume_host_processes_body\n" + old
        replace(old, new)
    replace("runtime_grow_resume_process_list_body:\n",
            "runtime_grow_resume_host_processes_body:\n    cmp qword ptr [r12 + 8], 0\n"
            "    jne runtime_grow_bad_early\n    mov rdx, [rsp + 80]\n"
            "    call runtime_host_processes_public_resume\n    jmp runtime_grow_done\n\n"
            "runtime_grow_resume_process_list_body:\n")
    replace("runtime_grow_process_list_body_dispatch:\n",
            "runtime_grow_host_processes_body_dispatch:\n    call runtime_host_processes_public_owned\n"
            "    jmp runtime_grow_done\n\nruntime_grow_process_list_body_dispatch:\n")
    anchor = "    cmp esi, 128\n    je runtime_grow_extract_chain_ok\n"
    replace(anchor, anchor + "    cmp esi, 126\n    je runtime_grow_extract_chain_ok\n")
    replace("runtime_grow_service_chain_120:\n    cmp edi, 128\n",
            "runtime_grow_service_chain_120:\n    cmp edi, 126\n"
            "    jne runtime_grow_host_processes_chain_retained\n    cmp esi, 127\n"
            "    jne runtime_grow_extract_chain_bad\n    jmp runtime_grow_extract_chain_ok\n"
            "runtime_grow_host_processes_chain_retained:\n    cmp edi, 128\n")
    replace("runtime_grow_classify_result:\n", "runtime_grow_classify_result:\n"
            "    cmp ebp, 126\n    je runtime_grow_text_gateway_result\n")
    replace("    mov r13, [rbx + 32]\n    cmp ebp, 130\n",
            "    mov r13, [rbx + 32]\n    cmp ebp, 135\n"
            "    je runtime_grow_host_processes_params_result\n"
            "    cmp ebp, 136\n    je runtime_grow_host_processes_message_result\n"
            "    cmp ebp, 138\n    je runtime_grow_host_processes_message_result\n"
            "    cmp ebp, 139\n    je runtime_grow_host_processes_message_result\n"
            "    cmp ebp, 130\n")
    replace("runtime_grow_process_list_params_result:\n", TYPED + "runtime_grow_process_list_params_result:\n")
    replace("runtime_grow_target:\nruntime_grow_target_flat:\n",
            "runtime_grow_target:\nruntime_grow_target_flat:\n"
            "    cmp edi, 126\n    je runtime_grow_target_host_processes_gateway\n"
            "    cmp edi, 138\n    je runtime_grow_target_host_processes_result\n")
    replace("runtime_grow_target_process_list_gateway:\n",
            "runtime_grow_target_host_processes_gateway:\n    cmp rsi, 4\n"
            "    ja runtime_grow_target_invalid\n"
            "    lea rdx, [rip + runtime_grow_host_processes_gateway_targets]\n"
            "    jmp runtime_grow_target_byte\n"
            "runtime_grow_target_host_processes_result:\n    cmp rsi, 3\n"
            "    ja runtime_grow_target_invalid\n"
            "    lea rdx, [rip + runtime_grow_host_processes_result_targets]\n"
            "    jmp runtime_grow_target_byte\nruntime_grow_target_process_list_gateway:\n")
    replace("runtime_grow_target_frontend:\n    cmp rsi, 41\n",
            "runtime_grow_target_frontend:\n    cmp rsi, 44\n")
    replace("    .zero 56 /* 121 owned SSH; 122..125 pure/fixed service inputs; 126..127 reserved. */\n",
            "    .zero 40 /* 121 owned SSH; 122..125 pure/fixed service inputs. */\n"
            "    .ascii \"HPCGA001\" /* 126 host-process gateway */\n"
            "    .quad 0 /* 127 owned host-process SSH caller */\n")
    replace("    .zero 48 /* 129 owned registry; 130..134 fixed native HIA leaves. */\n",
            "    .zero 48 /* 129 owned registry; 130..134 fixed native HIA leaves. */\n"
            "    .zero 24 /* 135 parameters; 136 configuration; 137 wire. */\n"
            "    .ascii \"HPRRA001\" /* 138 host-process result continuation */\n"
            "    .zero 24 /* 139 error; 140 pretty; 141 helper bundle. */\n"
            "runtime_grow_host_processes_gateway_targets:\n    .byte 135, 11, 136, 127, 138\n"
            "runtime_grow_host_processes_result_targets:\n    .byte 81, 10, 140, 139\n")
    anchor = "    .byte 128 /* selector41: process_list */\n"
    replace(anchor, anchor + "    .byte 0, 0, 126 /* selectors42/43 reserved; host_processes44 */\n")
    anchor = "    mov r8,[rbp+PN_LIST_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n"
    replace(anchor, anchor + "    mov r8,[rbp+PN_HP_ACTIVE]\n"
            "    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n")
    replace("    imul rax,rcx,7\npp_kind_done:\n",
            "    imul rax,rcx,7\n    test rax,rax\n    jnz pp_kind_done\n"
            "    mov rcx,[rbp+PN_HP_ACTIVE]\n    imul rax,rcx,8\npp_kind_done:\n")
    for label in ("ps_detach_done", "ps_restore_done", "pf_detach_done", "pf_restore_done"):
        anchor = "    cmp eax,7\n    je " + label + " /* Process inventory owns only its private native registry. */\n"
        replace(anchor, anchor + "    cmp eax,8\n    je " + label +
                " /* Remote host inventory owns no local Scope or write fence. */\n")
    replace("    cmp rax,128\n    je pump_accept_process_list_wait\n",
            "    cmp rax,126\n    je pump_accept_host_processes_wait\n"
            "    cmp rax,128\n    je pump_accept_process_list_wait\n")
    replace("pump_accept_process_list_wait:\n", "pump_accept_host_processes_wait:\n"
            "    mov qword ptr [rbp+PN_HP_ACTIVE],1\n    jmp pump_accept_frontend_returned\n"
            "pump_accept_process_list_wait:\n")
    replace("    cmp eax,7\n    je pump_handle_process_list_wait\n",
            "    cmp eax,8\n    je pump_handle_host_processes_wait\n"
            "    cmp eax,7\n    je pump_handle_process_list_wait\n")
    replace("pump_handle_process_list_wait:\n", "pump_handle_host_processes_wait:\n"
            "    mov rdi,rbp\n    call pump_host_processes_pending\n    jmp pump_frontend_done\n"
            "pump_handle_process_list_wait:\n")
    replace("    cmp eax,7\n    je pump_resume_process_list_prepare\n",
            "    cmp eax,8\n    je pump_resume_host_processes_prepare\n"
            "    cmp eax,7\n    je pump_resume_process_list_prepare\n")
    replace("pump_resume_process_list_prepare:\n", "pump_resume_host_processes_prepare:\n"
            "    mov rdi,rbp\n    mov rsi,r13\n    call pump_resume_host_processes\n"
            "    PM_RETURN\npump_resume_process_list_prepare:\n")
    for event in ("detach", "restore", "retire"):
        anchor = "    call pump_process_list_" + event + "\n"
        replace(anchor, anchor + "    mov rdi,rbp\n    call pump_host_processes_" + event + "\n")
    replace("    call pump_service_process_list\n",
            "    call pump_service_process_list\n    call pump_service_host_processes\n")
    replace("    call pump_process_list_clear_idle\n    mov qword ptr [r15+RG_SERVICE_CELL],0\n",
            "    call pump_process_list_clear_idle\n    call pump_host_processes_clear_idle\n"
            "    mov qword ptr [r15+RG_HOST_PROCESSES_CELL],0\n"
            "    mov qword ptr [r15+RG_SERVICE_CELL],0\n")
    replace("    call pump_close_process_list\n",
            "    call pump_close_process_list\n    call pump_close_host_processes\n")
    inverse = current
    for old, new in reversed(edits):
        assert inverse.count(new) == 1, new
        inverse = inverse.replace(new, old, 1)
    assert inverse.encode() == base
    assert 512 + 142 * 64 <= 16384 and 16384 + 142 * 64 <= 28672
    assert 28672 + 16 <= 28688 and 28688 + 16 <= 28704 and 28712 + 8 <= 32768
    spans = [(2608, 2920), (2944, 3256), (3280, 3576), (3584, 3920),
             (4096, 4104), (4128, 4256), (4256, 4384), (4384, 4408)]
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:])) and spans[-1][1] <= 8192
    author = root / HERE / "author_async.py"
    module = types.ModuleType("host_processes_async_author")
    module.__file__ = str(author)
    exec(compile(author.read_bytes(), str(author), "exec", dont_inherit=True), module.__dict__)
    parts = module.derive(root)
    names = ("runtime_mcp_task_host_processes_v1.S", "runtime_mcp_host_processes_bridge_v1.S",
             "public_host_processes_ssh.S")
    symbols = sorted(set(re.findall(r"\bHP_([A-Z_]+)", parts[names[-1]].decode())))
    assert symbols == ["CAPTURE", "JOIN", "LIBRARY_MEMORY", "LIBRARY_ORIGIN", "RELEASE", "SHUTDOWN", "START", "SUBMIT"]
    constants = "".join(".equ HP_" + name + ",RS_" + name + "\n" for name in symbols)
    additions = "\n.section .text\n" + constants + "\n.section .text\n".join(
        parts[name].decode() for name in names) + "\n.section .text\n"
    before_aliases = current + additions
    text, aliases = before_aliases, []

    def splice(start, end, new):
        nonlocal text
        old = text[start:end]
        text = text[:start] + new + text[end:]
        aliases.append((start, old, new))

    for name in re.findall(r"^\.global ([A-Za-z_][A-Za-z_0-9]*)$", text, re.M):
        if name == "_start":
            continue
        alias = name + "_flat"
        if "\n" + alias + ":" not in text:
            old = "\n" + name + ":"
            assert text.count(old) == 1
            at = text.index(old)
            splice(at, at + len(old), old + "\n" + alias + ":")
        pattern = r"\b(call|jmp) " + re.escape(name) + r"\b"
        for match in reversed(list(re.finditer(pattern, text))):
            splice(match.start(), match.end(), match[1] + " " + alias)
        old = "[rip + " + name + "]"
        for match in reversed(list(re.finditer(re.escape(old), text))):
            splice(match.start(), match.end(), "[rip + " + alias + "]")
    check = text
    for at, old, new in reversed(aliases):
        assert check[at:at + len(new)] == new
        check = check[:at] + old + check[at + len(new):]
    assert check == before_aliases and check.endswith(additions)
    check = check[:-len(additions)]
    for old, new in reversed(edits):
        check = check.replace(new, old, 1)
    assert check.encode() == base
    proof = {"schema": "hepta.runtime.public-host-processes.integration.v1",
             "baseline": identity(base), "assembled_source": identity(text.encode()),
             "transforms": edits, "alias_splices": aliases,
             "additions": {name: identity(parts[name]) for name in names},
             "async_composition": json.loads(parts["async_composition.json"]),
             "author": identity(Path(__file__).read_bytes()),
             "whole_previous_public_prefix_inverse_exact": True,
             "global_slots": [126, 127, *range(135, 142)], "selector": 44,
             "reserved_observation_selectors": [42, 43],
             "gateway_children": [135, 11, 136, 127, 138], "result_children": [81, 10, 140, 139],
             "pending_edges": [[18, 126], [126, 127]],
             "layout": {"slots": 142, "table": 16384, "engine": 32768,
                        "work_high": 28672, "output_high": 28688, "high_bitmap_bytes": 16,
                        "host_processes_cell": 28712, "process_hub": 1256,
                        "node_spans": spans, "node_capacity": 8192, "node_guard_bytes": 4096},
             "normal_cancellation_notification_destroys_future": False,
             "current_unix_master_transport_qualified": False,
             "public_route_qualified": False, "whole_cold_qualified": False,
             "production_activated": False}
    return text.encode(), proof


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "base", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.runtime, args.base.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "combined.S").write_bytes(raw)
    (args.output / "integration.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"source": identity(raw), "whole_previous_public_prefix_inverse_exact": True}))
