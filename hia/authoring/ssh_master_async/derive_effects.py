#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive per-original-worker physical master effects with complete inverses."""
import hashlib,json,re
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
PINS={
 "authoring/ssh_master_lifecycle/owner_carrier.S":dict(bytes=10880,sha256="237a69119f1bc02def08fa4ac2c6ea2ea0c8764e943878ed118256a9c8aba70f"),
 "authoring/ssh_master_lifecycle/owner_spawn.S":dict(bytes=8691,sha256="8f623bfd62b6a2dc64f6c8fa526fff38a6cd463a42e9f88bde19aa0131d7adad"),
 "authoring/ssh_master_control/carrier.S":dict(bytes=6398,sha256="89bb9d1a7b912e347db4b12fa7fc7bf634bcfb0fc199a530086b5caaff7ecb43"),
 "authoring/ssh_group_async/bridge.S":dict(bytes=12895,sha256="4a529117d73e6050ab65c38e62b94d753fca9fa9ad4cb6e93e8e1ab61f55671f")}
PARENT=dict(bytes=15057,sha256="0a23d5e3250f07c464d5e95f71d98176f38286e6cf617e156f7b09d6a5b4314d")
LAYOUT={
 "mo_output": {
  "at": 512,
  "bytes": 83200
 },
 "mo_ack": {
  "at": 83712,
  "bytes": 83200
 },
 "mo_wire_output": {
  "at": 166912,
  "bytes": 83200
 },
 "mo_wire_work": {
  "at": 250112,
  "bytes": 8
 },
 "mo_child": {
  "at": 250128,
  "bytes": 96
 },
 "mo_spawn_command": {
  "at": 250224,
  "bytes": 73728
 },
 "mo_argv": {
  "at": 323952,
  "bytes": 224
 },
 "mo_envp": {
  "at": 324176,
  "bytes": 65536
 },
 "mo_pipes": {
  "at": 389712,
  "bytes": 16
 },
 "mo_exec_word": {
  "at": 389728,
  "bytes": 8
 },
 "mo_spawn_return": {
  "at": 389744,
  "bytes": 64
 },
 "mo_parent_pid": {
  "at": 389808,
  "bytes": 8
 },
 "mo_sigmask": {
  "at": 389824,
  "bytes": 8
 },
 "mo_delay": {
  "at": 389840,
  "bytes": 16
 },
 "sm_ack": {
  "at": 389856,
  "bytes": 8320
 },
 "sm_output": {
  "at": 398176,
  "bytes": 256
 },
 "sm_work": {
  "at": 398432,
  "bytes": 1024
 },
 "sm_address": {
  "at": 399456,
  "bytes": 128
 },
 "sm_option_length": {
  "at": 399584,
  "bytes": 8
 },
 "sm_pollfd": {
  "at": 399600,
  "bytes": 8
 },
 "sm_liveness": {
  "at": 399616,
  "bytes": 8
 },
 "sm_pidfd": {
  "at": 399632,
  "bytes": 8
 },
 "sm_clock": {
  "at": 399648,
  "bytes": 16
 },
 "me_group": {
  "at": 399664,
  "bytes": 2048
 },
 "me_group_view": {
  "at": 401712,
  "bytes": 224
 },
 "me_group_request": {
  "at": 401936,
  "bytes": 128
 },
 "me_parent_view": {
  "at": 402064,
  "bytes": 83328
 },
 "me_record": {
  "at": 485392,
  "bytes": 334720
 },
 "me_reply": {
  "at": 820112,
  "bytes": 4352
 },
 "me_worker_view": {
  "at": 824464,
  "bytes": 128
 }
}
def derive(runtime,folder):
    runtime,folder=Path(runtime),Path(folder);sources={};relations={};pieces=[]
    for name,expected in PINS.items():
        raw=(runtime/name).read_bytes();assert pin(raw)==expected,(name,pin(raw),expected);sources[name]=raw
    def selected(name,begin=None,end=None,rewrites=(),prefix="",suffix=""):
        raw=sources[name];text=raw.decode()
        first=0 if begin is None else text.index(begin)
        last=len(text) if end is None else text.index(end,first+1)
        if begin is not None:assert text.count(begin)==1
        if end is not None:assert text.count(end)==1
        original=text[first:last];value=original;operations=[]
        def edit(before,after):
            nonlocal value
            n=value.count(before);assert n>0 and before!=after and after not in value,(name,before)
            value=value.replace(before,after);operations.append(dict(before=before,after=after,count=n))
        for before,after in rewrites:edit(before,after)
        # Only operands naming one declared original mutable object can move.
        for label,row in LAYOUT.items():
            before="[rip+"+label
            if before in value:edit(before,"[rbp+ME_"+label.upper())
        mutable=re.findall(r"\[rip\+(\w+)",value)
        assert set(mutable)<= {"mo_ssh","mo_null"},(name,mutable)
        inverse=value
        for operation in reversed(operations):
            assert inverse.count(operation["after"])==operation["count"],operation
            inverse=inverse.replace(operation["after"],operation["before"])
        assert inverse==original
        assert (text[:first]+inverse+text[last:]).encode()==raw
        pieces.append((prefix+value+suffix).encode())
        relations[name]=dict(source=pin(raw),selected=pin(original.encode()),derived=pin(value.encode()),
            prefix=pin(prefix.encode()),suffix=pin(suffix.encode()),begin=first,end=last,rewrites=operations,
            whole_source_inverse_exact=True)
    owner=sources["authoring/ssh_master_lifecycle/owner_carrier.S"].decode()
    group=owner[owner.index("mo_group:\n"):owner.index("mo_release:\n")]
    selected("authoring/ssh_master_lifecycle/owner_carrier.S","mo_wire:\n","mo_acknowledge:\n",[
        ("call mo_wire_hia","call me_wire_hia"),("call mo_control_hia","call me_control_hia"),
        (group,"mo_group:\n    jmp me_group_dispatch\n")],".section .text\n",
        "    jmp mo_acknowledge\n")
    assert pieces[0].endswith(b"    rep movsb\n    jmp mo_acknowledge\n")
    selected("authoring/ssh_master_lifecycle/owner_spawn.S")
    selected("authoring/ssh_master_control/carrier.S","sm_dispatch_effect:\n","sm_completed:\n",
        [("sm_failed","mo_failed"),("    jmp sm_invoke\n","    mov rax,rsi\n    ret\n")],
        ".section .text\nmo_control_physical:\n")
    prelude=".intel_syntax noprefix\n"+''.join(".equ ME_"+name.upper()+","+str(row["at"])+"\n" for name,row in LAYOUT.items())
    template=(folder/"effects.S").read_bytes()
    value=prelude.encode()+template+b"\n"+b"\n".join(pieces)
    assert b".bss" not in value and b".data\n" not in value
    parent=(folder/"parent.S").read_bytes();assert pin(parent)==PARENT
    parent_extra=(folder/"effect_parent.S").read_bytes()
    products={"master-effects.S":value,"effect-parent.S":parent+b"\n"+parent_extra,
              "effect-group.S":sources["authoring/ssh_group_async/bridge.S"]}
    relation=dict(schema="hepta.runtime.master-effects-source-relation.v1",source_only=True,
        original_physical_sources=PINS,selected=relations,layout=LAYOUT,actor_template=pin(template),
        original_parent=PARENT,parent_append=pin(parent_extra),original_parent_prefix_exact=True,
        original_group_adapter=PINS["authoring/ssh_group_async/bridge.S"],
        unchanged_group_adapter_bytes=True,split_original_tail_fallthrough_preserved="mo_acknowledge",
        products={n:pin(v) for n,v in products.items()},
        actual_native_qualified=False,public_hub_integrated=False,production_activated=False)
    return products,relation
if __name__=="__main__":
    import argparse,os
    os.umask(0o022)
    p=argparse.ArgumentParser();p.add_argument("--runtime",type=Path,required=True)
    p.add_argument("--source",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    values,proof=derive(a.runtime,a.source)
    for name,raw in values.items():(a.output/name).write_bytes(raw)
    (a.output/"EFFECT_SOURCE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
