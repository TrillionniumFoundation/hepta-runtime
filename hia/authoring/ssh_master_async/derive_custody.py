#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose a distinct custody recipient while retaining complete prior owners."""
import ast,hashlib,json,types
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
PINS={
 "derive_effect_worker.py":{"bytes":3284,"sha256":"ba3fdcb070ae8136cf9f611fb1bd49805dea2f287148067aa1df65b44e97ff1d"},
 "derive_effects.py":{"bytes":7110,"sha256":"f1bc7e81063305294c0d14f12efbf7454d77ff84b4c1c77fd63d7319f77ea42c"},
 "derive_effect_cases.py":{"bytes":8213,"sha256":"1c14f4a972fc8799299ea2bc0afdaf2685ba2ac50f6700b54fb34e80ec90bfef"},
 "effects_fixture.c":{"bytes":11054,"sha256":"c8cbc7fb3c3d86819b8927ca62a65a330add69dd11442ede81b2384d93d1c89f"}}
def module(folder,name):
    raw=(folder/name).read_bytes();assert pin(raw)==PINS[name],name
    m=types.ModuleType("custody_original_"+Path(name).stem);m.__file__=str(folder/name)
    exec(compile(raw,str(folder/name),"exec",dont_inherit=True),m.__dict__);return m
def changed(raw,pairs):
    text=raw.decode();changes=[]
    for before,after in pairs:
        assert before!=after and text.count(before)==1 and after not in text,before
        text=text.replace(before,after,1);changes.append(dict(before=before,after=after,count=1))
    inverse=text
    for row in reversed(changes):
        assert inverse.count(row["after"])==1,row
        inverse=inverse.replace(row["after"],row["before"],1)
    assert inverse.encode()==raw
    return text.encode(),dict(original=pin(raw),derived=pin(text.encode()),changes=changes,complete_prior_inverse_exact=True)
def derive(runtime,folder):
    runtime,folder=Path(runtime),Path(folder)
    worker,worker_prior=module(folder,"derive_effect_worker.py").derive(folder)
    values,parent_prior=module(folder,"derive_effects.py").derive(runtime,folder)
    worker,worker_relation=changed(worker,[
        (".equ RW_INPUT,512\n",".equ RW_CUSTODY,232\n.equ RW_CUSTODY_BYTES,240\n.equ RW_INPUT,512\n"),
        (".Lrw_close_not_retired:\n    cmp qword ptr [r12],0\n",
         ".Lrw_close_not_retired:\n"
         "    mov rax,0x3130305443415248\n    cmp [r12],rax\n    jne .Lrw_close_original_unmoved\n"
         "    mov rdi,[rbp+RW_CUSTODY]\n    test rdi,rdi\n    jz rw_busy_locked\n"
         "    mov rsi,[rbp+RW_CUSTODY_BYTES]\n    mov rdx,r12\n    mov ecx,57344\n"
         "    mov r8,[rbp+200]\n    test r8,r8\n    jz rw_bad_locked\n    mov r9,[r8+104]\n"
         "    call ssh_root_custody_verify\n    test rax,rax\n    jnz rw_unlock_return\n"
         "    jmp .Lrw_close_request\n.Lrw_close_original_unmoved:\n    cmp qword ptr [r12],0\n")])
    parent,parent_relation=changed(values["effect-parent.S"],[
        (".equ PA_INPUT,256\n",".equ PA_CUSTODY,208\n.equ PA_CUSTODY_BYTES,216\n.equ PA_INPUT,256\n"),
        ("    cmp rax,3\n    jne pa_busy_locked\n.Lpa_check_original_child:\n",
         "    cmp rax,3\n    je .Lpa_check_original_child\n    cmp rax,2\n    jne pa_busy_locked\n"
         "    mov rdi,[rbp+PA_CUSTODY]\n    test rdi,rdi\n    jz pa_busy_locked\n"
         "    mov rsi,[rbp+PA_CUSTODY_BYTES]\n    mov rdx,[rbp+PA_ROOT]\n    mov ecx,57344\n"
         "    mov r8,rbp\n    mov r9,[rbp+PA_SPAN]\n    call ssh_root_custody_verify\n"
         "    test rax,rax\n    jnz pa_unlock\n.Lpa_check_original_child:\n")])
    worker_extra=(folder/"custody_worker.S").read_bytes();parent_extra=(folder/"custody_parent.S").read_bytes()
    values["effect-worker.S"]=worker+b"\n"+worker_extra
    values["effect-parent.S"]=parent+b"\n"+parent_extra
    values["root-custody.S"]=(folder/"custody.S").read_bytes()
    proof=dict(schema="hepta.runtime.root-custody-native-source-relation.v1",
        prior_effect_worker=worker_prior,prior_master_effects=parent_prior,
        worker=worker_relation,parent=parent_relation,worker_append=pin(worker_extra),parent_append=pin(parent_extra),
        original_root_policy_and_adapter_unchanged=True,old_root_workspace_never_reset=True,
        original_worker_pending_delivery_mask_and_clear_tid_join_guards_retained=True,
        complete_prior_source_inverse_exact=True,
        products={n:pin(v) for n,v in values.items()},
        actual_native_qualified=False,retained_root_error_custody_qualified=False,
        public_hub_integrated=False,production_activated=False)
    return values,proof
def cases(runtime,folder):
    folder=Path(folder);prior,relation=module(folder,"derive_effect_cases.py").derive(runtime)
    old_report=('report.update(status="OWNED_MASTER_EFFECTS_NINE_CASES_PASS", native_master_lifecycle_qualified=False,\n'
        '        owned_worker_nine_cases_qualified=True, retained_root_error_custody_qualified=False,\n'
        '        original_twelve_case_domain_replaced=False, excluded_cases=list(\n'
        '        ("root-unknown-entry", "root-mode-changed", "deadline-plus-root-error")))')
    new_report=('report.update(status="OWNED_MASTER_EFFECTS_NINE_CASES_PASS", native_master_lifecycle_qualified=False,\n'
        '        owned_worker_twelve_cases_executed=True, retained_root_error_custody_qualified=False,\n'
        '        original_twelve_case_domain_replaced=False, excluded_cases=[])')
    before=('    for index, name in enumerate(names):\n'
        '        if name in ("root-unknown-entry", "root-mode-changed", "deadline-plus-root-error"):\n'
        '            continue\n        folder = out / name\n')
    raw,proof=changed(prior,[(before,'    for index, name in enumerate(names):\n        folder = out / name\n'),(old_report,new_report)])
    # The status is distinct, while every original case body/finally is exact.
    text=raw.decode();count=text.count('"OWNED_MASTER_EFFECTS_NINE_CASES_PASS"');assert count==4
    text=text.replace('"OWNED_MASTER_EFFECTS_NINE_CASES_PASS"','"OWNED_MASTER_CUSTODY_TWELVE_CASES_EXECUTED"')
    proof["status_change"]=dict(before="OWNED_MASTER_EFFECTS_NINE_CASES_PASS",after="OWNED_MASTER_CUSTODY_TWELVE_CASES_EXECUTED",count=count)
    original=(Path(runtime)/"authoring/ssh_master_lifecycle/qualify_owner.py").read_bytes()
    def loop(value):
        tree=ast.parse(value);fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="worker")
        return next(n for n in fn.body if isinstance(n,ast.For) and isinstance(n.target,ast.Tuple))
    assert ast.dump(loop(original),include_attributes=False)==ast.dump(loop(text),include_attributes=False)
    inverse=text.replace('"OWNED_MASTER_CUSTODY_TWELVE_CASES_EXECUTED"','"OWNED_MASTER_EFFECTS_NINE_CASES_PASS"')
    for change in reversed(proof["changes"]):inverse=inverse.replace(change["after"],change["before"],1)
    assert inverse.encode()==prior
    for change in reversed(relation["changes"]):
        assert inverse.count(change["after"])==change["count"]
        inverse=inverse.replace(change["after"],change["before"])
    assert inverse.encode()==original
    result=text.encode()
    return result,dict(schema="hepta.runtime.root-custody-complete-original-twelve-cases.v1",
        prior_nine_case_relation=relation,extension=proof,derived=pin(result),
        complete_original_source_inverse_exact=True,all_twelve_case_bodies_and_finally_ast_exact=True,
        all_original_time_limits_unchanged=True,selected_cases=12,excluded_cases=[],
        actual_native_qualified=False,retained_root_error_custody_qualified=False,public_hub_integrated=False)
if __name__=="__main__":
    import argparse,os
    os.umask(0o022);p=argparse.ArgumentParser()
    for n in ("runtime","source","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    values,proof=derive(a.runtime,a.source);raw,case_proof=cases(a.runtime,a.source)
    values["qualify_custody_cases.py"]=raw
    for name,body in values.items():(a.output/name).write_bytes(body)
    (a.output/"CUSTODY_SOURCE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    (a.output/"CUSTODY_CASE_RELATION.json").write_text(json.dumps(case_proof,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="CUSTODY_SOURCE_RELATION_PASS",products=len(values),original_cases=12,native_execution=False)))
