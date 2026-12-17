# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Seal the reviewed 711 controls without starting CI or changing Git."""
import ast
import base64
import copy
import difflib
import hashlib
import io
import json
from pathlib import Path
import zipfile

HERE=Path(__file__).resolve().parent
ORIGINAL=HERE.parents[1]/'full_ci_original/controls'
ROOT='/home/qq/wsp22_p1_full_ci_ef7f2d66edc9_v2'
HEAD='711deab7dcbec77a1a750d7b28c5b074aad649e0'
TREE='f7d2998344340c596d44c984496e4340ee52ac50'
OWNER_SHA='6ba22c80afa757784e966df179dc9ea28b6d6b42108551a18239785c18fc09c1'
ADMISSION={'bytes':8618,'sha256':'0d1a1fdba8eedde7917faede82e8a1fd2525113ac15f1248f1d0f0ccf6675c61'}
TOOLS_SHA='b8085089a6584ab90270040e876f41b043bc6d1080327f0a4e2ca20a3f40d230'

def need(ok,label):
    if not ok:raise RuntimeError(label)

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def write(name,raw):
    with (HERE/name).open('xb') as f:f.write(raw)
    return pin(raw)

def main():
    need(not (HERE/'SEAL.json').exists(),'one_materialization_only')
    original=json.loads((HERE.parent/'original_entry_and_request.json').read_bytes())
    old_request=json.loads(original['request'])
    need(old_request['host']=='ai395' and old_request['executable']=='/usr/bin/python3.14'
         and old_request['memory_max_bytes']==15032385536 and old_request['timeout_seconds']==9180
         and old_request['cpu_quota_percent']==100 and old_request['args'][-1]==TOOLS_SHA,'exact_original_outer_caps_and_tools')
    owner=(HERE/'run_full_ci.py').read_bytes();need(pin(owner)['sha256']==OWNER_SHA,'root_reviewed_owner_unchanged')
    assignments={}
    for node in ast.parse(owner).body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            if node.targets[0].id in ('PATCHES','HEAD','TREE'):assignments[node.targets[0].id]=ast.literal_eval(node.value)
    need(assignments['HEAD']==HEAD and assignments['TREE']==TREE and len(assignments['PATCHES'])==5,'five_exact_compiled_deltas')
    original_gates=json.loads((ORIGINAL/'GATES.json').read_bytes())
    gates=json.loads((HERE/'GATES.json').read_bytes())
    need(gates['steps']==original_gates['steps'] and len(gates['steps'])==19,'all_nineteen_original_gate_metadata')
    gates.update(schema='wsp-source-exact-CI-gates.v2',compared_compiled_paths=534,
        compiled_src_and_Cargo_paths_required=534,exact_unchanged_compiled_paths=529,
        short_owned_TMPDIR='/home/qq/w5p1',passed_source_filesystem_admission=ADMISSION,
        reviewed_production_and_test_deltas=assignments['PATCHES'],
        initial_disk_floor_bytes=30064771072,initial_memory_floor_bytes=12884901888,
        disk_unit_correction='30064771072 bytes is 28 GiB; the earlier 30 GiB summary was incorrect',
        source_preparation_is_CI_or_capacity_reservation=False)
    gates['prior_c6_source_failure']={'source_commit':'c6e41dde28bf828823ee10dca7d09a13af836209',
        'gate':'GATE_07','exit_code':100,'result_bytes':21583,
        'result_sha256':'f6ae56785316dc64f847f478c5f697ea452fe215cc19cb17dfd1ffd5d9cf34d6',
        'completed_gates':6,'run_tests':2881,'passed_tests':2880,'failed_tests':1,'skipped_tests':46,
        'preserved':True,'gates_08_through_19_not_run':True}
    (HERE/'GATES.json').write_bytes(canonical(gates))
    # The original carried two cfg-test deltas are preserved as history. The
    # new five-delta table is relative to the same old product source snapshot.
    need(gates['reviewed_cfg_test_deltas']==original_gates['reviewed_cfg_test_deltas'],'carried_original_history')
    for name in ('ci_control_common.py','source_byte_boundary.py'):
        need((HERE/name).read_bytes()==(ORIGINAL/name).read_bytes(),'unchanged_original_control:'+name)
    for step in gates['steps']:
        raw=(HERE/step['path']).read_bytes()
        need(raw==(ORIGINAL/step['path']).read_bytes() and pin(raw)=={k:step[k] for k in ('bytes','sha256')},'original_step:'+step['path'])
    entry=original['qualified']
    old_root='/home/qq/wsp_f64_full_ci_20261216_5177_v3/controls'
    need(entry.count(old_root)==1 and entry.count('wsp-source-full-CI-controls.v1')==1,'bounded_entry_changes')
    entry=entry.replace(old_root,ROOT+'/controls').replace('wsp-source-full-CI-controls.v1','wsp-source-full-CI-controls.v2')
    write('qualified_entry.py',entry.encode())
    names=['GATES.json','check_checkout.py','ci_control_common.py','run_full_ci.py','source_byte_boundary.py']+[s['path'] for s in gates['steps']]
    need(len(names)==len(set(names))==24,'exact_control_count')
    for name in names+['qualified_entry.py','bootstrap_controls.py']:
        raw=(HERE/name).read_bytes();need(len(raw)<=65536,'control_cap:'+name)
        if name.endswith('.py'):ast.parse(raw,filename=name)
    seal=canonical({'schema':'wsp-source-full-CI-controls.v2','files':{n:pin((HERE/n).read_bytes()) for n in sorted(names)}})
    seal_pin=write('SEAL.json',seal)
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name in sorted([*names,'SEAL.json']):
            info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100600<<16
            z.writestr(info,(HERE/name).read_bytes())
    archive=buf.getvalue();need(len(archive)<=131072,'bounded_archive')
    archive_pin=write('CONTROLS.zip',archive)
    payload=canonical({'schema':'wsp-source-full-CI-control-stage.v2','root':ROOT,
        'archive':{**archive_pin,'base64':base64.b64encode(archive).decode()},'seal':seal_pin})
    need(len(payload)<=262144,'bounded_payload');payload_pin=write('STAGE_INPUT.json',payload)
    qualification=copy.deepcopy(old_request)
    qualification.update(args=['-I','-B','-u','-c',entry,seal_pin['sha256'],TOOLS_SHA],cwd=ROOT,
        idempotency_key='wsp22-p1-original19-ci-711-ai395-ef7f2d66edc9-v1')
    stage=copy.deepcopy(old_request)
    stage.update(args=['-I','-B','-u','-c',(HERE/'bootstrap_controls.py').read_text(),payload_pin['sha256']],
        cwd='/home/qq',stdin=payload.decode(),timeout_seconds=60,memory_max_bytes=805306368,
        idempotency_key='wsp22-p1-original19-controls-ai395-ef7f2d66edc9-v1')
    write('UNEXECUTED_STAGE_REQUEST.json',canonical(stage))
    write('UNEXECUTED_QUALIFICATION_REQUEST.json',canonical(qualification))
    diff=[]
    for name,old in [('qualified_entry.py',original['qualified']),('bootstrap_controls.py',original['bootstrap'])]:
        diff.extend(difflib.unified_diff(old.splitlines(keepends=True),(HERE/name).read_text().splitlines(keepends=True),fromfile='original-v3/'+name,tofile='prepared-711/'+name))
    write('ENTRY_AND_STAGING.diff',''.join(diff).encode())
    report={'schema':'wsp22-p1-original19-sealed-controls.v1','status':'SEALED_NOT_STAGED_OR_EXECUTED',
        'source_commit':HEAD,'source_tree':TREE,'owner':pin(owner),'control_seal':seal_pin,'control_archive':archive_pin,
        'stage_payload':payload_pin,'original_workflow_steps_preserved':19,'compiled_paths':534,'unchanged_compiled_paths':529,
        'source_preparation':ADMISSION,'original_tools_receipt_sha256':TOOLS_SHA,'original_host':'ai395',
        'outer_memory_max_bytes':15032385536,'outer_timeout_seconds':9180,'outer_cpu_quota_percent':100,
        'python_executable':'/usr/bin/python3.14','initial_free_disk_floor_bytes':30064771072,
        'initial_MemAvailable_floor_bytes':12884901888,'gate_free_disk_floor_bytes':4294967296,
        'gate_MemAvailable_floor_bytes':8589934592,'live_free_disk_floor_bytes':2147483648,
        'short_owned_TMPDIR':'/home/qq/w5p1','owner_and_child_logical_file_limit_bytes':69793218560,
        'Cargo_profiles_unmodified':True,'CARGO_BUILD_JOBS':'1','CARGO_INCREMENTAL':'0','copy_or_reuse_target_cache':False,
        'resource_capacity_reserved':False,'cleanup_included':False,'automatic_retry':False,'remote_processes_started':0,
        'full_CI_success_claimed':False,'actual_source_preparation_complete':True}
    write('PACKET.json',canonical(report));print(json.dumps(report,sort_keys=True))

if __name__=='__main__':main()
