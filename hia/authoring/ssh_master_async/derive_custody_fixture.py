#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add custody observation to the complete original owned-master fixture."""
import hashlib,json
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
ORIGINAL=dict(bytes=11054,sha256="c8cbc7fb3c3d86819b8927ca62a65a330add69dd11442ede81b2384d93d1c89f")
EXTRA=r'''
static struct hia_root_custody custody,custody_copy;
static struct hia_root_custody_view custody_view;
static struct hia_root_continuation retained_before,retained_after;
static int retained_root;
static void custody_prepare(void){
    retained_root=u(parent_view.output,88)==2;
    assert(ssh_root_custody_view(&custody,sizeof(custody),&custody_view,sizeof(custody_view))==-16);
    memcpy(&before_view,&parent_view,sizeof(before_view));
    if(!retained_root){assert(u(parent_view.output,88)==3);return;}
    assert((u(parent_view.output,112)&8)==8);
    memcpy(&retained_before,&root,sizeof(root));
    assert(ssh_master_root_retire(&parent,sizeof(parent))==-16);
    assert(ssh_root_worker_close(&worker,sizeof(worker))==-16);
    assert(!memcmp(&root,&retained_before,sizeof(root)));
    assert(ssh_master_root_transfer_custody(&parent,sizeof(parent),&custody,sizeof(custody)-8)==-22);
    memcpy(&custody_copy,&custody,sizeof(custody));
    assert(ssh_master_root_transfer_custody(&parent,sizeof(parent),&custody_copy,sizeof(custody_copy))==-22);
    assert(!memcmp(&root,&retained_before,sizeof(root)));
    assert(!ssh_master_root_transfer_custody(&parent,sizeof(parent),&custody,sizeof(custody)));
    assert(ssh_master_root_transfer_custody(&parent,sizeof(parent),&custody,sizeof(custody))==-16);
    memcpy(&retained_after,&root,sizeof(root));
    for(size_t i=0;i<sizeof(root);++i){
        if(i<8||(i>=168&&i<184))continue;
        assert(retained_before.bytes[i]==root.bytes[i]);
    }
    assert(u(root.bytes,0)==UINT64_C(0x3130305443415248));
    assert(u(root.bytes,168)==(uint64_t)(uintptr_t)&custody&&u(root.bytes,176)==sizeof(custody));
    assert(u(root.bytes,256+112)==2&&u(root.bytes,256+160)==1);
    struct hia_root_view old_view;
    assert(ssh_root_async_view(&root,sizeof(root),&old_view,sizeof(old_view))==-22);
    assert(ssh_root_async_retire(&root,sizeof(root))==-22);
    assert(ssh_root_worker_close(&worker,sizeof(worker))==-16);
    memcpy(&custody_copy,&custody,sizeof(custody));
    assert(ssh_root_custody_view(&custody_copy,sizeof(custody_copy),&custody_view,sizeof(custody_view))==-22);
    assert(!ssh_root_custody_view(&custody,sizeof(custody),&custody_view,sizeof(custody_view)));
    assert(custody_view.status==1&&custody_view.calls==1);
    assert(custody_view.root==(uint64_t)(uintptr_t)&root&&custody_view.worker==(uint64_t)(uintptr_t)&worker);
    assert(custody_view.parent==(uint64_t)(uintptr_t)&parent);
    save("owned-root-before-transfer.bin",&retained_before,sizeof(retained_before));
    save("owned-root-after-transfer.bin",&retained_after,sizeof(retained_after));
}
static void custody_after_join(void){
    assert(!memcmp(before_view.output,parent_view.output,sizeof(parent_view.output)));
    if(retained_root){
        assert(!memcmp(&root,&retained_after,sizeof(root)));
        assert(!ssh_root_custody_view(&custody,sizeof(custody),&custody_view,sizeof(custody_view)));
        assert(custody_view.status==1&&custody_view.calls==3);
        assert(u(custody_view.output,112)==2&&u(custody_view.output,120)==1);
        assert(observations[4].calls==3&&observations[4].tid==main_tid);
        save("owned-custody-terminal.bin",&custody_view,sizeof(custody_view));
        save("owned-root-after-join.bin",&root,sizeof(root));
    }else{
        assert(!observations[4].calls);
        assert(ssh_root_custody_view(&custody,sizeof(custody),&custody_view,sizeof(custody_view))==-16);
    }
    assert(!observations[4].error&& !close((int)observations[4].fd));
    char report[1024];
    int n=snprintf(report,sizeof(report),
        "{\"status\":\"ROOT_CUSTODY_OBSERVED\",\"retained\":%s,\"calls\":%llu,"
        "\"worker_joined\":true,\"complete_original_root_unchanged_except_transfer_tag\":%s,"
        "\"runtime_retry_or_root_removal\":false,\"original_owner\":%u,"
        "\"old_api_reuse_refused\":%s,\"copied_receiver_refused\":%s,"
        "\"public_hub_integrated\":false,\"production_activated\":false}\n",
        retained_root?"true":"false",(unsigned long long)observations[4].calls,
        retained_root?"true":"false",retained_root?2u:3u,
        retained_root?"true":"false",retained_root?"true":"false");
    assert(n>0&&(size_t)n<sizeof(report));save("owned-custody-summary.json",report,(size_t)n);
}
'''
def derive(folder):
    folder=Path(folder);raw=(folder/"effects_fixture.c").read_bytes();assert pin(raw)==ORIGINAL
    text=raw.decode();changes=[]
    def edit(before,after):
        nonlocal text
        assert before!=after and text.count(before)==1 and after not in text
        text=text.replace(before,after,1);changes.append(dict(before=before,after=after,count=1))
    edit('#include "effects.h"\n','#include "custody.h"\n')
    edit('extern void ssh_master_control_hia(void),ssh_original_group_hia(void);\n',
         'extern void ssh_master_control_hia(void),ssh_original_group_hia(void);\nextern void ssh_root_custody_hia(void);\n')
    edit('static struct observer observations[4];\n','static struct observer observations[5];\n')
    edit('int main(int argc,char **argv){\n',EXTRA+'\nint main(int argc,char **argv){\n')
    before=('    const char *names[4]={"owned-parent.bin","owned-root.bin","owned-effects.bin","owned-group.bin"};\n'
        '    for(unsigned i=0;i<4;++i)observations[i].fd=(uint64_t)file(names[i]);\n')
    after=('    const char *names[5]={"owned-parent.bin","owned-root.bin","owned-effects.bin","owned-group.bin","owned-custody.bin"};\n'
        '    for(unsigned i=0;i<5;++i)observations[i].fd=(uint64_t)file(names[i]);\n'
        '    struct hia_root_observer co={root_worker_fixture_observe,&observations[4]};\n'
        '    assert(!ssh_root_custody_init(&custody,sizeof(custody),(void*)ssh_root_custody_hia,&co));\n')
    edit(before,after)
    edit('    uint64_t stack=w.stack;int eventfd=(int)w.eventfd;uint64_t until=now()+UINT64_C(3000000000);\n',
         '    custody_prepare();\n    uint64_t stack=w.stack;int eventfd=(int)w.eventfd;uint64_t until=now()+UINT64_C(3000000000);\n')
    edit('    view();save("owned-parent-terminal.bin",&parent_view,sizeof(parent_view));\n',
         '    view();save("owned-parent-terminal.bin",&parent_view,sizeof(parent_view));\n    custody_after_join();\n')
    inverse=text
    for change in reversed(changes):
        assert inverse.count(change["after"])==1
        inverse=inverse.replace(change["after"],change["before"],1)
    assert inverse.encode()==raw
    output=text.encode()
    return output,dict(schema="hepta.runtime.root-custody-private-observer-source-relation.v1",
        original=ORIGINAL,derived=pin(output),changes=changes,whole_original_fixture_inverse_exact=True,
        original_master_policy_and_original_inner_time_limits_unchanged=True,
        added_code_private_observation_only=True,runtime_root_policy_implemented_in_hia=True,
        actual_native_qualified=False,public_hub_integrated=False)
if __name__=="__main__":
    import argparse,os
    os.umask(0o022);p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    raw,proof=derive(a.source);(a.output/"custody_fixture.c").write_bytes(raw)
    (a.output/"FIXTURE_SOURCE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
