#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the complete public prefix with the observation owned-request pair.

This structural author does not select substitute child implementations. The
process factory and every selected route must be linked and separately admitted
before this prefix is eligible for an installed/public qualification.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re

BASE = {"bytes": 1101463, "sha256":
        "6875595dad31d2b63cb0be20d07d3abda82c055b40d1256721a1e444cb2155f3"}
TASK = {"bytes": 10977, "sha256":
        "1f2a2c5c160141cb630f48d16ee91edd981d9eabadba1f6be0a7b8a972834062"}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def task_source(raw):
    if identity(raw) != TASK:
        raise ValueError("Complete original request-pair source differs")
    previous = raw.decode()
    current = previous
    edits = []

    def replace(old, new, count=None):
        nonlocal current
        actual = current.count(old)
        if not actual or (count is not None and actual != count):
            raise ValueError(("task replacement", old, actual, count))
        current = current.replace(old, new)
        edits.append((old, new, actual))

    for old, new in (("health", "observation"), ("PH_MASK", "POBS_MASK"),
                     ("PH_OUTPUT", "POBS_OUTPUT"), ("ph_", "pobs_task_"),
                     ("PN_H_", "PN_OBS_"), ("PM_HEALTH_HUB", "PM_OBSERVATION_HUB")):
        replace(old, new)
    replace(".equ POBS_MASK,1572864", ".equ POBS_MASK,384", 1)
    replace(".equ POBS_OUTPUT,524288", ".equ POBS_OUTPUT,128", 1)
    replace("[r15+RG_WORK_HIGH]", "[r15+RG_WORK_HIGH+8]")
    replace("[r15+RG_OUTPUT_HIGH]", "[r15+RG_OUTPUT_HIGH+8]")
    replace("83*64", "135*64")
    replace("+24],84", "+24],136", 1)
    replace("+24],83", "+24],135", 1)
    replace("],-1572865", "],-385", 2)
    for bitmap in ("RG_WORK_HIGH", "RG_OUTPUT_HIGH"):
        replace(f"bt qword ptr [r15+{bitmap}+8],20\n",
                f"bt qword ptr [r15+{bitmap}+8],8\n", 1)
        for instruction in ("bt", "btr"):
            replace(f"{instruction} qword ptr [r15+{bitmap}+8],19\n",
                    f"{instruction} qword ptr [r15+{bitmap}+8],7\n", 1)
    replace("call runtime_observation_public_close\n",
            "call runtime_observation_process_close\n", 1)
    # Preserve the full old task protocol, including its actual close/poll loop.
    inverse = current
    for old, new, count in reversed(edits):
        if inverse.count(new) != count:
            raise ValueError("Ambiguous task inverse")
        inverse = inverse.replace(new, old)
    if inverse != previous:
        raise ValueError("Complete original task inverse differs")
    return current.encode(), {"source": TASK, "transforms": edits,
                              "whole_original_request_pair_inverse_exact": True}


def derive(base, task_raw, carrier, extra_parts=()):
    if identity(base) != BASE:
        raise ValueError("Complete current public prefix differs")
    original = base.decode()
    current = original
    edits = []

    def replace(old, new):
        nonlocal current
        if current.count(old) != 1:
            raise ValueError(("prefix replacement", old[:140], current.count(old)))
        current = current.replace(old, new, 1)
        edits.append((old, new))

    replace(".equ RG_SLOTS, 135\n", ".equ RG_SLOTS, 137\n")
    replace(".equ RG_SERVICE_CELL,28704\n",
            ".equ RG_SERVICE_CELL,28704\n.equ RG_OBSERVATION_CELL,28712\n")
    replace("    .zero 1080 /* 135 fixed slots, with request-owned native process inventory. */",
            "    .zero 1096 /* 137 fixed slots; the last pair owns process observations. */")
    replace(".equ PM_SERVICE_HUB,1248\n",
            ".equ PM_SERVICE_HUB,1248\n.equ PM_OBSERVATION_HUB,1256\n")
    replace(".equ PN_S_VIEW,3880\n",
            ".equ PN_S_VIEW,3880\n.equ PN_OBS_ACTIVE,3904\n"
            ".equ PN_OBS_DESCRIPTORS,3920\n.equ PN_OBS_CONTINUATIONS,4048\n"
            ".equ PN_OBS_CONTEXT,4176\n.equ PN_OBS_WORKMAP,4184\n.equ PN_OBS_OUTMAP,4192\n")
    replace("    cmp qword ptr [r12+PM_BARRIER],0\n    jne public_span_fail\n"
            "    mov edi,4096\n    call view_allocate_flat\n",
            "    cmp qword ptr [r12+PM_BARRIER],0\n    jne public_span_fail\n"
            "    mov edi,8192\n    call view_allocate_flat\n")
    replace("    mov rdi,rbp\n    mov esi,8192\n    mov eax,11\n    syscall\n",
            "    mov rdi,rbp\n    mov esi,12288\n    mov eax,11\n    syscall\n")
    anchor = "    or rax, [r15 + RG_SERVICE_CELL] /* The process service query cell must be detached. */\n"
    replace(anchor, anchor + "    or rax, [r15 + RG_OBSERVATION_CELL] /* Same process capability, detached after callers. */\n")
    anchor = "    call runtime_process_list_public_destroy_flat\n    test rax, rax\n    jnz runtime_grow_destroy_done\n"
    # The original non-global destroy name has no generated flat alias.
    if current.count(anchor) == 0:
        anchor = anchor.replace("runtime_process_list_public_destroy_flat",
                                "runtime_process_list_public_destroy")
    replace(anchor, anchor + "    call runtime_observation_public_destroy\n"
            "    test rax, rax\n    jnz runtime_grow_destroy_done\n")
    for resume, label in ((False, "runtime_grow_process_list_body_dispatch"),
                          (True, "runtime_grow_resume_process_list_body")):
        prefix = "runtime_grow_resume_observation_body" if resume else "runtime_grow_observation_body_dispatch"
        replace(f"    cmp ebp, 129\n    je {label}\n",
                f"    cmp ebp, 136\n    je {prefix}\n    cmp ebp, 129\n    je {label}\n")
    replace("runtime_grow_resume_process_list_body:\n",
            "runtime_grow_resume_observation_body:\n"
            "    cmp qword ptr [r12 + 8], 0\n    jne runtime_grow_bad_early\n"
            "    mov rdx, [rsp + 80]\n    call runtime_observation_public_resume\n"
            "    jmp runtime_grow_done\n\nruntime_grow_resume_process_list_body:\n")
    replace("runtime_grow_process_list_body_dispatch:\n",
            "runtime_grow_observation_body_dispatch:\n"
            "    call runtime_observation_public_owned\n    jmp runtime_grow_done\n\n"
            "runtime_grow_process_list_body_dispatch:\n")
    replace("    cmp esi, 128\n    je runtime_grow_extract_chain_ok\n",
            "    cmp esi, 128\n    je runtime_grow_extract_chain_ok\n"
            "    cmp esi, 135\n    je runtime_grow_extract_chain_ok\n")
    replace("runtime_grow_service_chain_120:\n    cmp edi, 128\n",
            "runtime_grow_service_chain_120:\n    cmp edi, 135\n"
            "    jne runtime_grow_retained_observation_chain\n"
            "    cmp esi, 136\n    jne runtime_grow_extract_chain_bad\n"
            "    jmp runtime_grow_extract_chain_ok\n"
            "runtime_grow_retained_observation_chain:\n    cmp edi, 128\n")
    replace("runtime_grow_classify_result:\n",
            "runtime_grow_classify_result:\n"
            "    cmp ebp, 135\n    je runtime_grow_text_gateway_result\n")
    replace("runtime_grow_target:\nruntime_grow_target_flat:\n",
            "runtime_grow_target:\nruntime_grow_target_flat:\n"
            "    cmp edi, 135\n    je runtime_grow_target_observation_gateway\n")
    replace("runtime_grow_target_process_list_gateway:\n",
            "runtime_grow_target_observation_gateway:\n"
            "    test rsi, rsi\n    jnz runtime_grow_target_invalid\n"
            "    mov eax, 136\n    ret\nruntime_grow_target_process_list_gateway:\n")
    replace("runtime_grow_target_frontend:\n    cmp rsi, 41\n",
            "runtime_grow_target_frontend:\n    cmp rsi, 43\n")
    anchor = "    .zero 48 /* 129 owned registry; 130..134 fixed native HIA leaves. */\n"
    replace(anchor, anchor + '    .ascii "PJOWGA01" /* 135 observation gateway */\n'
            "    .quad 0 /* 136 owned observation body; private children are process capabilities. */\n")
    anchor = "    .byte 128 /* selector41: process_list */\n"
    replace(anchor, anchor + "    .byte 135, 135 /* selectors42/43: process_read/process_status */\n")
    anchor = "    mov r8,[rbp+PN_LIST_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n"
    replace(anchor, anchor + "    mov r8,[rbp+PN_OBS_ACTIVE]\n"
            "    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n")
    replace("    imul rax,rcx,7\npp_kind_done:\n",
            "    imul rax,rcx,7\n    test rax,rax\n    jnz pp_kind_done\n"
            "    mov rcx,[rbp+PN_OBS_ACTIVE]\n    imul rax,rcx,8\npp_kind_done:\n")
    for label in ("ps_detach_done", "ps_restore_done", "pf_detach_done", "pf_restore_done"):
        anchor = ("    cmp eax,7\n    je " + label
                  + " /* Process inventory owns only its private native registry. */\n")
        replace(anchor, anchor + "    cmp eax,8\n    je " + label
                + " /* Observation owns private operation and retained audit futures. */\n")
    replace("    cmp rax,128\n    je pump_accept_process_list_wait\n",
            "    cmp rax,135\n    je pump_accept_observation_wait\n"
            "    cmp rax,128\n    je pump_accept_process_list_wait\n")
    replace("pump_accept_process_list_wait:\n",
            "pump_accept_observation_wait:\n    mov qword ptr [rbp+PN_OBS_ACTIVE],1\n"
            "    jmp pump_accept_frontend_returned\npump_accept_process_list_wait:\n")
    replace("    cmp eax,7\n    je pump_handle_process_list_wait\n",
            "    cmp eax,8\n    je pump_handle_observation_wait\n"
            "    cmp eax,7\n    je pump_handle_process_list_wait\n")
    replace("pump_handle_process_list_wait:\n",
            "pump_handle_observation_wait:\n    mov rdi,rbp\n    call pump_observation_pending\n"
            "    jmp pump_frontend_done\npump_handle_process_list_wait:\n")
    replace("    cmp eax,7\n    je pump_resume_process_list_prepare\n",
            "    cmp eax,8\n    je pump_resume_observation_prepare\n"
            "    cmp eax,7\n    je pump_resume_process_list_prepare\n")
    replace("pump_resume_process_list_prepare:\n",
            "pump_resume_observation_prepare:\n    mov rdi,rbp\n    mov rsi,r13\n"
            "    call pump_resume_observation\n    PM_RETURN\npump_resume_process_list_prepare:\n")
    for event in ("detach", "restore", "retire"):
        anchor = "    call pump_process_list_" + event + "\n"
        replace(anchor, anchor + "    mov rdi,rbp\n    call pump_observation_" + event + "\n")
    replace("    call pump_service_process_list\n",
            "    call pump_service_process_list\n    call pump_service_observation\n")
    replace("    call pump_process_list_clear_idle\n    mov qword ptr [r15+RG_SERVICE_CELL],0\n",
            "    call pump_process_list_clear_idle\n    call pump_observation_clear_idle\n"
            "    mov qword ptr [r15+RG_OBSERVATION_CELL],0\n"
            "    mov qword ptr [r15+RG_SERVICE_CELL],0\n")
    replace("    call pump_close_process_list\n",
            "    call pump_close_process_list\n    call pump_close_observation\n")
    anchor = "    mov [r15 + RG_SERVICE_CELL], rdi\n"
    replace(anchor, anchor + "    lea rdi, [r12 + PM_OBSERVATION_HUB]\n"
            "    mov [r15 + RG_OBSERVATION_CELL], rdi\n"
            "    mov rsi, r15\n    mov rdx, [r12 + PM_READ_ENV]\n"
            "    call runtime_observation_process_bind\n"
            "    test rax, rax\n    jnz public_span_fail\n")
    inverse = current
    for old, new in reversed(edits):
        if inverse.count(new) != 1:
            raise ValueError("Ambiguous complete prefix inverse")
        inverse = inverse.replace(new, old, 1)
    if inverse.encode() != base:
        raise ValueError("Complete current prefix inverse differs")
    spans = [(3584, 3888), (3904, 3912), (3920, 4048),
             (4048, 4176), (4176, 4200)]
    if not (all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
            and spans[-1][1] <= 8192
            and 512 + 137 * 64 <= 16384
            and 16384 + 137 * 64 <= 28672
            and 28712 + 8 <= 32768):
        raise ValueError("Native graph private layout overlaps")
    task, task_proof = task_source(task_raw)
    parts = [("runtime_mcp_task_observation_v1.S", task),
             ("observation_public_native_bridge.S", carrier), *extra_parts]
    if len({name for name, _ in parts}) != len(parts):
        raise ValueError("Repeated native source name")
    # The standalone carriers export their private APIs for qualification.
    # Inside this one flat text object they are local symbols. This changes
    # assembler binding only and avoids unresolved PLT relocations from macro
    # exports; every source byte is retained by an exact reverse transform.
    localized = []
    linkage = {}
    for name, raw in parts:
        source = raw.decode()
        rows = []
        local = source
        pattern = re.compile(r"^([ \t]*)\.(?:global|globl)([ \t]+[^\n]+)$", re.M)
        for match in reversed(list(pattern.finditer(local))):
            before = match[0]
            after = match[1] + ".local" + match[2]
            local = local[:match.start()] + after + local[match.end():]
            rows.append((match.start(), before, after))
        check = local
        for at, before, after in reversed(rows):
            if check[at:at + len(after)] != after:
                raise ValueError("Private native linkage inverse differs: " + name)
            check = check[:at] + before + check[at + len(after):]
        if check != source:
            raise ValueError("Complete private native linkage source differs")
        localized.append(local)
        linkage[name] = dict(source=identity(raw),local_source=identity(local.encode()),splices=rows,
                             complete_source_inverse_exact=True)
    additions = "\n.section .text\n" + "\n.section .text\n".join(localized) + "\n.section .text\n"
    before_aliases = current + additions
    text = before_aliases
    aliases = []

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
            if text.count(old) != 1:
                raise ValueError(("native export definition", name))
            at = text.index(old)
            splice(at, at + len(old), old + "\n" + alias + ":")
        for match in reversed(list(re.finditer(r"\b(call|jmp) " + re.escape(name) + r"\b", text))):
            splice(match.start(), match.end(), match[1] + " " + alias)
        for old, new in (("[rip + " + name + "]", "[rip + " + alias + "]"),
                         ("[rip+" + name + "]", "[rip+" + alias + "]")):
            for match in reversed(list(re.finditer(re.escape(old), text))):
                splice(match.start(), match.end(), new)
    check = text
    for at, old, new in reversed(aliases):
        if check[at:at + len(new)] != new:
            raise ValueError("Native alias inverse differs")
        check = check[:at] + old + check[at + len(new):]
    if check != before_aliases or not check.endswith(additions):
        raise ValueError("Native additions inverse differs")
    check = check[:-len(additions)]
    for old, new in reversed(edits):
        check = check.replace(new, old, 1)
    if check.encode() != base:
        raise ValueError("Final complete public prefix inverse differs")
    return text.encode(), dict(
        schema="hepta.runtime.public-process.observation-public-integration.v1",
        baseline=BASE, assembled_source=identity(text.encode()),
        transforms=edits, alias_splices=aliases, task_composition=task_proof,
        additions={name: identity(raw) for name, raw in parts},
        private_native_linkage=linkage,
        whole_previous_public_prefix_inverse_exact=True,
        retained_global_slots=list(range(135)), global_slots=[135, 136],
        selectors=[42, 43], gateway_children=[136], pending_edges=[[18, 135], [135, 136]],
        layout=dict(slots=137, engine=32768, table=16384, node_bytes=8192,
                    guarded_node_bytes=12288, observation_cell=28712,
                    process_cell=1256, observation_node_spans=spans),
        normal_cancellation_notification_destroys_future=False,
        actual_process_factory_and_selected_routes_required=True,
        public_route_qualified=False, whole_runtime_qualified=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "task", "carrier", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    raw, proof = derive(a.base.read_bytes(), a.task.read_bytes(), a.carrier.read_bytes())
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / "combined.S").write_bytes(raw)
    (a.output / "PROJECTION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: proof[k] for k in ("assembled_source", "whole_previous_public_prefix_inverse_exact",
                                         "public_route_qualified")}))


if __name__ == "__main__":
    main()
