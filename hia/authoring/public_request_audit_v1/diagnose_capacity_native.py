#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe genuine ordinary admissions across native root ticket-table growth.

The complete HIA daemon owns admission, retention, live-state and completion.
The external observer supplies real sockets, sealed memfds and kernel leases.
Native state is read only to verify physical relocation and full row custody.
No old cold, installed or root-route admission is inferred from this gate.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
import traceback

HERE='authoring/public_request_audit_v1/'
HEPTA='fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
TREE='6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
COMPILER='6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
ROLES=('session','files','records','archive','layout','retention','root','scan','write',
       'recovery','leases','open','response','metadata','intent','history','archive_query','batch','index',
       'index_tree','json')
def need(value,reason):
    if not value:raise ValueError(reason)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def word(raw,at=0):return struct.unpack_from('<Q',raw,at)[0]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','build','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,'isolated -I -B required')
    for name in ('runtime','hepta','build'):setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir(parents=True,exist_ok=False)
    started=time.monotonic_ns();captures={};a=None;child=None;control=None;mem=None
    report=dict(schema='hepta.runtime.root-request-audit-dynamic-capacity-native.v1',status='RUNNING',
        ordinary_admissions=[],completions=[],controls=[],observations=[],growth=[],
        maximum_simultaneously_active=0,root_audit_lifecycle_integrated=False,
        public_route_registered=False,complete_cold_qualified=False,installed_qualified=False,
        original_rust_differential_executed=False,native_state_read_only=True,production_activated=False)
    def save():(args.output/'REPORT.json').write_bytes(encoded(report))
    def read(path):
        path=Path(path).absolute();before=path.lstat()
        need(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1,
             'canonical single-link source required: '+str(path))
        raw=path.read_bytes();after=path.lstat()
        need(all(getattr(before,k)==getattr(after,k) for k in
            ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')),'source changed')
        need(path not in captures or captures[path]==raw,'captured source changed');captures[path]=raw;return raw
    def git(*cmd):return subprocess.check_output(['git','-C',str(args.hepta),*cmd],timeout=20)
    try:
        read(Path(__file__))
        need(git('rev-parse','HEAD').decode().strip()==HEPTA and git('rev-parse','HEAD^{tree}').decode().strip()==TREE
             and git('status','--porcelain','--untracked-files=no')==b'','original invocation tree differs')
        profile=json.loads(read(args.runtime/HERE/'capacity-generated/CAPACITY_COMPONENTS.json'))
        need(profile['roles']==list(ROLES) and profile['whole_original_source_inverse_exact'] is True
             and profile['original_21_role_sources_unchanged'] is True and profile['initial_capacity']==32
             and profile['root_initialization_magic']=='HRAAUD02','explicit root source profile differs')
        for name,expected in profile['inputs'].items():need(pin(read(args.runtime/name))==expected,'root source closure differs')
        for name,expected in profile['outputs'].items():
            need(pin(read(args.runtime/HERE/'capacity-generated'/name))==expected,'root generated source differs')
        build=json.loads(read(args.build/'BUILD.json'));rows=json.loads(read(args.build/'IMAGES.json'))
        need(build['schema']=='hepta.runtime.current-root-growing-request-audit-development-build.v1'
             and build['status']=='DEVELOPMENT_NATIVE_BUILD_PASS' and build['fresh_compiles']==22
             and build['root_dynamic_capacity_source']==pin(read(args.runtime/HERE/'capacity-generated/CAPACITY_COMPONENTS.json'))
             and build['original_compile_seconds']==20 and build['original_compile_output_and_workspace_bytes']==1<<20
             and build['complete_cold_qualified'] is False,'complete current root native build differs')
        template=json.loads(read(args.build/'root-template.json'))
        prefix=bytearray(base64.b64decode(template['prefix'],validate=True));pieces={}
        for role in (*ROLES,'packer'):
            row=rows[role];source=read(Path(row['source']));image=read(Path(row['image']))
            receipt=json.loads(read(Path(row['compile_receipt'])))
            need(row['source_sha256']==pin(source)['sha256'] and row['image_sha256']==pin(image)['sha256']
                 and receipt['input_sha256']==pin(source)['sha256'] and receipt['produced_sha256']==pin(image)['sha256']
                 and receipt['artifact_sha256']==COMPILER and receipt['source_unchanged'] is True
                 and receipt['forbidden_compiler_modules_loaded']==[] and receipt['abi_status']==0
                 and receipt['limits']['output_capacity']==receipt['limits']['workspace_bytes']==1<<20,
                 'actual fresh compiler call custody differs: '+role)
            if role!='packer':pieces[role]=image
        final_size=len(prefix)+sum(map(len,pieces.values()));struct.pack_into('<QQ',prefix,96,final_size,final_size)
        at=len(prefix)
        for role in ROLES:
            hole=template['holes'][role];struct.pack_into('<I',prefix,hole,at-hole-4)
            need(build['component_extents'][role]==dict(offset=at,**pin(pieces[role])),'full native role extent differs')
            at+=len(pieces[role])
        executable=Path(build['actual_executable']['path']);actual=read(executable)
        need(actual==prefix+b''.join(pieces.values()) and build['actual_executable']==dict(path=str(executable),**pin(actual)),
             'entire HIA-produced root executable differs')
        report['native_build']=dict(executable=pin(actual),build=pin(read(args.build/'BUILD.json')),
            source_profile=pin(read(args.runtime/HERE/'capacity-generated/CAPACITY_COMPONENTS.json')),
            complete_image_reconstructed=True,fresh_native_role_compiles=22)
        for name in ('tests/hia_request_audit_native_support.py','tests/hia_metadata_batch_native_support.py',
                     'tools/generate_hia_mcp_request_audit_batch_common.py'):
            need(read(args.hepta/name)==git('show',HEPTA+':'+name),'complete original observer differs')
        sys.path.insert(0,str(args.hepta))
        from tests.hia_metadata_batch_native_support import MetadataAudit
        from tests.hia_request_audit_native_support import good
        with MetadataAudit(args.output/'legacy-state',executable,args.output/'legacy-wire') as legacy_owner:
            legacy=legacy_owner.prepare()
            need(legacy['status']!=0 and legacy['reason']==1,'root candidate accepted legacy initialization')
        need(legacy_owner.proc.returncode==65 and (args.output/'legacy-wire/stderr.log').read_bytes()==b'',
             'original invalid-initialization process lifetime differs')
        report['controls'].append(dict(label='legacy-initialization-refused',response=legacy,actual_exit=65))
        a=MetadataAudit(args.output/'state',executable,args.output/'wire')
        initial=a.frame(0);initial[:8]=b'HRAAUD02';good(a.exchange('prepare-root',initial))
        header=os.pread(a.fd,128,128)
        need(header[:8]==b'HIAAUS01' and word(header,24)==0 and header[112:120]==b'HRACTB01',
             'actual root capability profile differs')
        mem=os.open(f'/proc/{a.proc.pid}/mem',os.O_RDONLY|os.O_CLOEXEC)
        def snapshot(label):
            mappings=Path(f'/proc/{a.proc.pid}/maps').read_text();bases=[]
            for line in mappings.splitlines():
                row=line.split();lo,hi=(int(x,16) for x in row[0].split('-'))
                if row[1]=='rw-p' and len(row)==5 and hi-lo==30<<20:bases.append(lo)
            need(len(bases)==1,'unique actual root state mapping absent')
            base=bases[0];raw=os.pread(mem,32,base+64000)
            capacity,tickets,receipts,pending=struct.unpack('<4Q',raw)
            need(capacity>=32 and capacity&(capacity-1)==0 and pending==0,'actual root table header differs')
            live=os.pread(mem,capacity*512,base+tickets);mirror=os.pread(mem,capacity*512,base+receipts)
            need(len(live)==len(mirror)==capacity*512,'complete dynamic rows unreadable')
            (args.output/(label+'.tickets.bin')).write_bytes(live)
            (args.output/(label+'.receipts.bin')).write_bytes(mirror)
            row=dict(label=label,base=base,capacity=capacity,ticket_offset=tickets,receipt_offset=receipts,
                     complete_tickets=pin(live),complete_receipts=pin(mirror))
            return row,live,mirror
        def admitted(slot,generation,tool='file_info',owner='a'*64,worker=None,target=''):
            row=good(a.begin(slot=slot,gen=generation,tool=tool,owner=owner,worker=worker,target=target))
            record_path=a.root/'request-audit'/(row['id']+'.json')
            if row['hot']:
                body=json.loads(record_path.read_bytes())
                need(set(body)=={'request_id','owner','tool_name','state','accepted_unix_ms','elapsed_ms'}
                     and body['request_id']==row['id'] and body['owner']==owner and body['tool_name']==tool
                     and body['state']=='unknown' and body['elapsed_ms'] is None,
                     'Unknown was not durable before completed admission')
            report['ordinary_admissions'].append(dict(slot=slot,generation=generation,owner=owner,tool=tool,response=row,
                durable_unknown_before_dispatch=True));return row
        def finished(ticket,state):
            row=good(a.finish(ticket,completion=state));report['completions'].append(dict(slot=ticket['slot'],state=state,response=row))
            return row
        def usage(label,active,total,completed=None,failed=None,unknown=None,owner='a'*64):
            row=good(a.query(label=label,kind=5,gen=900000+len(report['observations']),owner=owner))
            value=row['value'];need(value['active']==active and value['total_requests']==total,'actual live admission counts differ: '+label)
            for key,expected in [('completed',completed),('failed',failed),('unknown',unknown)]:
                if expected is not None:need(value[key]==expected,'actual completion count differs: '+label+'/'+key)
            report['maximum_simultaneously_active']=max(report['maximum_simultaneously_active'],active)
            report['observations'].append(dict(label=label,response=row));save();return row
        tickets=[];before=None
        for slot in range(65):
            a.lease(slot)
            if slot in (32,64):before=snapshot('before-grow-'+str(slot))
            ticket=admitted(slot,10000+slot);tickets.append(ticket)
            if slot in (32,64):
                after=snapshot('after-grow-'+str(slot));old,old_live,old_mirror=before;new,live,mirror=after
                need(new['capacity']==old['capacity']*2 and new['base']!=old['base']
                     and live[:len(old_live)]==old_live and mirror[:len(old_mirror)]==old_mirror,
                     'actual growth lost any prior ticket/receipt byte')
                report['growth'].append(dict(before=old,after=new,all_prior_row_bytes_equal=True,actual_mapping_moved=True))
            if slot in (30,31,32,63,64):usage('active-'+str(slot+1),slot+1,slot+1,0,0,0)
        duplicate=a.begin(slot=40,gen=99999,tool='file_info')
        need(duplicate['status']!=0 and duplicate['reason']==29,'a live growing slot was overwritten')
        report['controls'].append(dict(label='live-slot-40-overwrite-refused',response=duplicate))
        wrong=dict(tickets[64],generation=tickets[64]['generation']+1)
        stale=a.finish(wrong,completion=1)
        need(stale['status']!=0 and stale['reason']==29,'wrong generation beyond slot32 was completed')
        report['controls'].append(dict(label='wrong-generation-slot-64',response=stale))
        usage('scope-b-empty',0,0,0,0,0,owner='b'*64)
        read_r,read_w=os.pipe();ready_r,ready_w=os.pipe()
        code='import fcntl,os,sys\nfd=int(sys.argv[1]);ready=int(sys.argv[2]);control=int(sys.argv[3])\nfcntl.lockf(fd,fcntl.LOCK_EX,1,129,os.SEEK_SET)\nos.write(ready,b"R")\nos.close(ready)\nassert os.read(control,1)==b""\n'
        child=subprocess.Popen([sys.executable,'-I','-B','-c',code,str(a.fd),str(ready_w),str(read_r)],
            pass_fds=(a.fd,ready_w,read_r),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':''})
        os.close(read_r);os.close(ready_w);control=read_w
        need(os.read(ready_r,1)==b'R','independent worker did not acquire actual slot65 lease');os.close(ready_r)
        abandoned=admitted(65,11000,tool='host_health',worker=child.pid)
        usage('actual-independent-worker-66-active',66,66,0,0,0)
        os.close(control);control=None
        out,err=child.communicate(timeout=5);need(child.returncode==0 and out==err==b'','actual lease holder failed')
        usage('worker-exit-beyond-32',65,66,0,0,1)
        refused=a.finish(abandoned,completion=1,worker=child.pid)
        need(refused['status']!=0 and refused['reason']==29,'lost independent lease was completed')
        report['controls'].append(dict(label='independent-slot65-late-completion',response=refused))
        readers=[]
        for slot,tool in [(66,'request_status'),(67,'request_result')]:
            a.lease(slot);readers.append(admitted(slot,12000+slot,tool=tool,target=tickets[0]['id']))
        usage('retained-readers-67-active',67,68,0,0,1)
        for index,ticket in enumerate(tickets):finished(ticket,(index%3)+1 if index%3<2 else 0)
        usage('readers-beyond-32-remain-active',2,68,22,22,22)
        a.lease(68)
        bad=a.begin(slot=68,gen=14000,owner='b'*64,tool='request_status',target=tickets[0]['id'])
        need(bad['status']!=0 and bad['reason']==23,'cross-owner retained-read target accepted')
        a.release(68);report['controls'].append(dict(label='cross-owner-read-pin',response=bad))
        target=a.root/'request-audit'/(tickets[0]['id']+'.json')
        target_body=target.read_bytes()
        for index in range(129):
            slot=68+index;a.lease(slot)
            if slot==128:before=snapshot('before-grow-128')
            ticket=admitted(slot,20000+slot)
            if slot==128:
                after=snapshot('after-grow-128');old,old_live,old_mirror=before;new,live,mirror=after
                need(new['capacity']==256 and new['base']!=old['base'] and live[:len(old_live)]==old_live
                     and mirror[:len(old_mirror)]==old_mirror,'third actual growth lost retained read pins or receipt rows')
                report['growth'].append(dict(before=old,after=new,all_prior_row_bytes_equal=True,actual_mapping_moved=True))
            finished(ticket,1);a.release(slot)
        need(target.read_bytes()==target_body and len(list((a.root/'request-audit').glob('*.json')))==128,
             'root read pins beyond32 did not preserve exact hot target')
        finished(readers[0],1);a.release(66)
        a.lease(197);finished(admitted(197,21000),1);a.release(197)
        need(target.read_bytes()==target_body,'remaining second read pin was lost')
        finished(readers[1],1);a.release(67)
        a.lease(198);finished(admitted(198,21001),1);a.release(198)
        need(not target.exists(),'released final read pin retained stale protection')
        archive=a.root/'request-archive-v11'/(tickets[0]['id']+'.json')
        need(archive.read_bytes()==target_body,'retention changed complete durable target record')
        usage('final-original-outcomes',0,199,155,22,22)
        final=snapshot('final-capacity')
        need(final[0]['capacity']==256 and all(word(final[1],i*512)==0 for i in range(256)),
             'completed root tickets remain active')
        for slot in range(65):a.release(slot)
        os.close(mem);mem=None;a.close()
        need(a.proc.returncode==0 and (args.output/'wire/stderr.log').read_bytes()==b'','native root owner did not exit cleanly')
        report.update(status='PASS',actual_ordinary_admissions=len(report['ordinary_admissions']),
            actual_ordinary_completions=len(report['completions']),growth_capacities=[32,64,128,256],
            real_kernel_leases_executed=True,independent_worker_cancellation_beyond32=True,
            all_existing_ticket_and_receipt_bytes_preserved_across_real_relocation=True,
            read_pin_lifetime_beyond32_executed=True,hot_retention_bound=128,
            metadata_observation_not_used_as_ordinary_admission_evidence=True,
            original_pins_and_21_roles_unchanged=True)
    except BaseException as exc:
        report.update(status='FAIL',exception=repr(exc),traceback=traceback.format_exc());raise
    finally:
        if control is not None:os.close(control)
        if child is not None and child.poll() is None:child.kill();child.wait(timeout=5)
        if mem is not None:os.close(mem)
        if a is not None and a.proc.poll() is None:a.close()
        report['source_captures']={str(path):pin(raw) for path,raw in captures.items()}
        report['elapsed_ns']=time.monotonic_ns()-started
        for path,raw in captures.items():
            if path.exists() and path.read_bytes()!=raw:
                report['status']='FAIL';report.setdefault('terminal_source_changes',[]).append(str(path))
        save()
    print(json.dumps({key:report[key] for key in ('status','actual_ordinary_admissions',
        'maximum_simultaneously_active','growth_capacities','actual_ordinary_completions')},sort_keys=True))

if __name__=='__main__':main()
