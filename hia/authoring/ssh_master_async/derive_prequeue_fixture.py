#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe actual native admission order while retaining all original cases."""
import hashlib,json,types
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
PRIOR=dict(bytes=7762,sha256="e2122e8babd4459635df54cf31c34b10e83f8cc97d1c93d25e12912ea51314b0")
def derive(folder):
    folder=Path(folder);original=(folder/"derive_custody_fixture.py").read_bytes();assert pin(original)==PRIOR
    m=types.ModuleType("prequeue_prior_custody_fixture");m.__file__=str(folder/"derive_custody_fixture.py")
    exec(compile(original,m.__file__,"exec",dont_inherit=True),m.__dict__)
    raw,prior=m.derive(folder);text=raw.decode();changes=[]
    def edit(before,after):
        nonlocal text
        assert before!=after and text.count(before)==1 and after not in text,before
        text=text.replace(before,after,1);changes.append(dict(before=before,after=after,count=1))
    edit('#include "custody.h"\n','#include "prequeue.h"\n#include <pthread.h>\n')
    extra=(folder/"prequeue_fixture_extra.c").read_text()
    # Definitions use the original private observation helpers, before drive.
    head=extra[:extra.index("static void prequeue_snapshot(")]
    body=extra[extra.index("static void prequeue_snapshot("):]
    edit('static void inspect_pending(void){\n',head+'\nstatic void inspect_pending(void){\n    prequeue_accepted_hook();\n')
    edit('static void drive(void){\n',body+'\nstatic void drive(void){\n')
    edit('        view();inspect_pending();\n','        view();inspect_pending();prequeue_before_poll();\n')
    edit('        intptr_t r=ssh_master_async_poll(&effects,sizeof(effects));\n',
         '        unsigned char pq_before[256];prequeue_snapshot(pq_before);uint64_t pq_calls=observations[0].calls;\n'
         '        intptr_t r=ssh_master_async_poll(&effects,sizeof(effects));\n'
         '        prequeue_after_poll(r,pq_before,pq_calls);\n')
    edit('    assert(argc==2&&sizeof(effect_view)==83328);\n',
         '    assert((argc==2||argc==3)&&sizeof(effect_view)==83328);\n'
         '    if(argc==3){assert(sscanf(argv[2],"%u:%u:%u:%u",&hook_phase,&hook_flags,&hook_mode,&hook_hazard)==4);\n'
         '        assert(hook_phase>=1&&hook_phase<=11&&hook_flags>=1&&hook_flags<=3&&hook_mode>=1&&hook_mode<=5&&hook_hazard<=2);}\n')
    edit('    directory=argv[1];main_tid=(uint64_t)syscall(SYS_gettid);\n',
         '    directory=argv[1];main_tid=(uint64_t)syscall(SYS_gettid);\n    prequeue_steps_fd=file("prequeue-steps.bin");\n')
    edit('    atomic_store(&observations[2].hold,1);\n',
         '    atomic_store(&observations[2].hold,!hook_mode||hook_mode==3);\n'
         '    if(hook_mode==4)atomic_store(&observations[1].hold,1);\n')
    edit('            assert(r==0||r==1);\n',
         '            assert(r==1);\n'
         '            assert(ssh_master_prequeue_enable(&parent,sizeof(parent)-8)==-22);\n'
         '            assert(!ssh_master_prequeue_enable(&parent,sizeof(parent)));\n'
         '            assert(ssh_master_prequeue_enable(&parent,sizeof(parent))==-16);\n'
         '            assert(ssh_master_prequeue_view(&parent,sizeof(parent),&pq_view,sizeof(pq_view)-8)==-22);\n')
    edit('    assert(held_checked&&bound_checked);\n','    if(!hook_mode)assert(held_checked&&bound_checked);\n')
    edit('    if(!retained_root){assert(u(parent_view.output,88)==3);return;}\n',
         '    if(!retained_root){\n'
         '        if(u(parent_view.output,88)==0){assert(hook_mode&&u(parent_view.output,56)==0&&u(parent_view.output,64)==0);\n'
         '            for(size_t i=0;i<sizeof(root);++i)assert(root.bytes[i]==0);}\n'
         '        else {assert(u(parent_view.output,88)==3);}return;}\n')
    edit('        retained_root?"true":"false",retained_root?2u:3u,\n',
         '        retained_root?"true":"false",(unsigned)u(parent_view.output,88),\n')
    edit('    custody_after_join();\n','    custody_after_join();prequeue_finish();\n')
    edit('    for(unsigned i=0;i<4;++i){assert(!observations[i].error);assert(observations[i].calls>0);\n'
         '        assert(observations[i].tid==(i?tid:main_tid));assert(!close((int)observations[i].fd));}\n',
         '    for(unsigned i=0;i<4;++i){assert(!observations[i].error);if(!hook_mode)assert(observations[i].calls>0);\n'
         '        if(observations[i].calls){assert(observations[i].tid==(i?tid:main_tid));}assert(!close((int)observations[i].fd));}\n')
    edit('"\\"nonroot_worker_steps\\":%llu,\\"nonroot_delivered\\":%llu,\\"held_ticket_close_refused\\":true,"\n'
         '        "\\"caller_thread_effect_refused\\":true,\\"complete_bound_ack_mutations_refused\\":2,\\"native_clear_tid_joined\\":true,"',
         '"\\"nonroot_worker_steps\\":%llu,\\"nonroot_delivered\\":%llu,\\"held_ticket_close_refused\\":%s,"\n'
         '        "\\"caller_thread_effect_refused\\":%s,\\"complete_bound_ack_mutations_refused\\":%u,\\"native_clear_tid_joined\\":true,"')
    edit('        (unsigned long long)effect_view.worker_steps,(unsigned long long)effect_view.delivered);\n',
         '        (unsigned long long)effect_view.worker_steps,(unsigned long long)effect_view.delivered,\n'
         '        (held_checked||hook_held_checked)?"true":"false",(held_checked||hook_held_checked)?"true":"false",bound_checked?2u:0u);\n')
    inverse=text
    for row in reversed(changes):
        assert inverse.count(row["after"])==1
        inverse=inverse.replace(row["after"],row["before"],1)
    assert inverse.encode()==raw
    result=text.encode()
    return result,dict(schema="hepta.runtime.prequeue-private-observer-source-relation.v1",
        prior_author=PRIOR,prior=prior,changes=changes,complete_prior_fixture_inverse_exact=True,
        extra=pin(extra.encode()),derived=pin(result),original_inner_time_limits_unchanged=True,
        runtime_policy_still_hia_and_original_native_worker=True,
        private_flag_thread_calls_actual_nonblocking_flag_api=True,
        private_fault_injection_and_recovery_are_external_fixture_only=True,
        actual_native_qualified=False,prequeue_cancellation_qualified=False,public_hub_integrated=False)
if __name__=="__main__":
    import argparse,os
    os.umask(0o022);p=argparse.ArgumentParser()
    for n in ("source","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    raw,proof=derive(a.source);(a.output/"prequeue_fixture.c").write_bytes(raw)
    (a.output/"FIXTURE_SOURCE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PREQUEUE_PRIVATE_FIXTURE_SOURCE_PASS",bytes=len(raw))))
