# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Zero-native qualification of the appended persistence entry point."""
import errno
import json
import os
from pathlib import Path
import shutil
import sys
import time
import bootstrap
from bundle_contract import Bundle,pin
from native_bridge import NativeBridge
from quality import QualityAuthority
from lottery_owner import Refusal
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'factored_batch_recovery_v1'))
from durable import DurableWriter


def main():
    p=json.loads((HERE/'BOOTSTRAP_PROTOCOL.json').read_bytes())
    for n,q in p['implementation']['files'].items():assert pin((HERE.parent/n).read_bytes())==q
    out=Path(p['run_root']);out.mkdir(parents=True,exist_ok=False)
    writer=DurableWriter(out);save=writer.save
    save(out/'START.json',{'source_protocol':pin((HERE/'BOOTSTRAP_PROTOCOL.json').read_bytes()),
        'native_calls':0,'root_entropy_draws':0,'maximum_new_administrative_UUIDs':2})
    b=Bundle(HERE/'bundle',p['bundle_manifest_sha256'])
    n=NativeBridge(HERE.parent,p['qualifications'],out/'native-unused',save)
    q=QualityAuthority(b,n);args=(b,q,n,p['implementation'],save)
    results=[];start=time.process_time_ns()
    def reject(label,fn):
        try:fn()
        except (Refusal,OSError)as error:results.append({'name':label,'passed':True,'error_type':type(error).__name__})
        else:raise AssertionError('missing refusal '+label)
    owner=bootstrap.open_owner(out/'registered',*args,create=True)
    identity=owner.owner_sha;owner.close()
    owner=bootstrap.open_owner(out/'registered',*args)
    assert owner.owner_sha==identity;owner.close()
    results.append({'name':'registered_identity_cold_open','passed':True})
    missing=out/'missing-database';missing.mkdir()
    for f in ('OWNER.json','owner.lock'):shutil.copyfile(out/'registered'/f,missing/f)
    reject('missing_database_not_created',lambda:bootstrap.open_owner(missing,*args))
    assert not(missing/'owner.sqlite').exists()
    alias=out/'alias';alias.symlink_to(out/'registered',target_is_directory=True)
    reject('alias_rejected',lambda:bootstrap.open_owner(alias,*args))
    linked=out/'linked-database';linked.mkdir()
    for f in ('OWNER.json','owner.lock'):shutil.copyfile(out/'registered'/f,linked/f)
    (linked/'owner.sqlite').symlink_to(out/'registered/owner.sqlite')
    reject('database_symlink_rejected',lambda:bootstrap.open_owner(linked,*args))
    original=bootstrap._fsync_directory
    calls=[]
    def fail_parent(path):
        calls.append(str(path))
        if Path(path)==out:raise OSError(errno.EIO,'qualification injected parent directory fsync failure')
        original(path)
    bootstrap._fsync_directory=fail_parent
    try:reject('parent_sync_failure_prevents_ack',lambda:bootstrap.open_owner(out/'unacknowledged',*args,create=True))
    finally:bootstrap._fsync_directory=original
    assert calls==[str(out/'unacknowledged/objects'),str(out/'unacknowledged'),str(out)]
    reject('failed_create_cannot_reinitialize',lambda:bootstrap.open_owner(out/'unacknowledged',*args,create=True))
    owner=bootstrap.open_owner(out/'unacknowledged',*args)
    assert owner._head()=={'generation':0,'epoch':0,'fenced':0}
    owner.close();results.append({'name':'explicit_original_open_after_sync_fault','passed':True})
    assert n.sequence==n.completed==0
    result={'schema':'hepta-root-lottery-bootstrap-qualification-v1','completed':True,'checks':results,
        'native_calls':0,'root_entropy_draws':0,'new_parameter_publications':0,
        'new_administrative_UUIDs':2,'new_model_DP_gradients_worlds':0,'self_cpu_ns':time.process_time_ns()-start,
        'original_v1_owner_source_unchanged':True,'original_17_native_matrix_not_replayed':True}
    writer.release_reserve();save(out/'RESULT.json',result);print(json.dumps(result,sort_keys=True))


if __name__=='__main__':main()
