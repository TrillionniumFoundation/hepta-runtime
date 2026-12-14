#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute unified native root audit transport and lifecycle against the growing owner.

The observer never invents successful durable audit responses. Native HIA
constructs every admission/completion packet and accepts the actual daemon's
complete reply. Result-storage admission is a mandatory private continuation;
this component gate does not claim physical result retention or root wiring.
"""
from __future__ import annotations
import argparse
import ast
import base64
import ctypes
import hashlib
import itertools
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

HERE='authoring/public_request_audit_v1/'
HEPTA='fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
TREE='6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
COMPILER='6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
SOURCE='0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2'
OBSERVER='830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30'
LOADER='authoring/public_process_wait_v1/diagnose_native.py'
LOADER_PIN={'bytes':28217,'sha256':'c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f'}
PRIOR='cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
ROLES=('session','files','records','archive','layout','retention','root','scan','write',
       'recovery','leases','open','response','metadata','intent','history','archive_query','batch','index','index_tree','json')
INVALID=0xffffffff

def need(value,reason):
    if not value:raise ValueError(reason)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def words(*values):return struct.pack('<'+'Q'*len(values),*values)
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def changed(raw,at,value):
    raw=bytearray(raw);struct.pack_into('<Q',raw,at,value);return bytes(raw)
def module(path,raw):
    value=types.ModuleType('root_lifecycle_'+path.stem);value.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True),value.__dict__);return value

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','generation-directory','daemon-build','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,'isolated -I -B required')
    for name in ('runtime','hepta','generation_directory','daemon_build'):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'calls').mkdir();captures={};image=None;daemon=None;instances=[];transport_images={};transport_drivers=[];started=time.monotonic_ns()
    report=dict(schema='hepta.runtime.root-request-lifecycle-native.v1',status='RUNNING',
        native_calls=[],classifications=[],ordinary_admissions=[],completions=[],controls=[],observations=[],
        complete_cold_qualified=False,installed_qualified=False,public_route_registered=False,
        root_dispatch_lifecycle_integrated=False,physical_result_storage_executed=False,
        original_rust_differential_executed=False,production_activated=False)
    report.update(schema='hepta.runtime.root-request-audit-unified-transport-native.v1',mechanical_actions=[],reference_comparisons=[],high_slot_stale_packet_drains=[],transport_exchanges=[])
    def save():(args.output/'REPORT.json').write_bytes(encoded(report))
    def read(path):
        path=Path(path).absolute();before=path.lstat()
        need(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1,'ordinary source required: '+str(path))
        raw=path.read_bytes();after=path.lstat()
        need(all(getattr(before,k)==getattr(after,k) for k in
            ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')),'source changed')
        need(path not in captures or captures[path]==raw,'captured source changed');captures[path]=raw;return raw
    def git(*cmd):return subprocess.check_output(['git','-C',str(args.hepta),*cmd],timeout=20)
    try:
        current_observer=read(Path(__file__))
        original_observer=read(args.runtime/HERE/'diagnose_lifecycle_native.py')
        derivation=json.loads(read(args.runtime/HERE/'ROOT_TRANSPORT_OBSERVER_DERIVATION.json'))
        need(pin(current_observer)==derivation['current'] and pin(original_observer)==derivation['original'],
             'complete original/current observer binding differs')
        restored=current_observer.decode()
        for change in reversed(derivation['changes']):
            need(restored.count(change['after'])==change['count'],'whole original observer inverse anchor differs')
            restored=restored.replace(change['after'],change['before'])
        need(restored.encode()==original_observer,'whole original lifecycle observer inverse differs')
        report['original_lifecycle_campaign_retained']=True
        need(git('rev-parse','HEAD').decode().strip()==HEPTA and git('rev-parse','HEAD^{tree}').decode().strip()==TREE
             and git('status','--porcelain','--untracked-files=no')==b'','original invocation source differs')
        directory=args.generation_directory;compiler_path=directory/'B3.image.bin'
        compiler=read(compiler_path);observer=read(directory/'native-observer.elf')
        need(pin(compiler)=={'bytes':646696,'sha256':COMPILER} and pin(observer)=={'bytes':1107,'sha256':OBSERVER},
             'current development compiler identity differs')
        generations=[]
        for label in ('B1','B2','B3'):
            receipt=json.loads(read(directory/(label+'.receipt.json')))
            source=read(directory/(label+'.input.bin'));product=read(directory/(label+'.image.bin'))
            output=read(directory/(label+'.output.bin'))
            need(pin(source)=={'bytes':475486,'sha256':SOURCE} and product==compiler and receipt['status']=='returned'
                 and receipt['abi_status']==0 and receipt['source_unchanged'] is True and receipt['forbidden_compiler_modules_loaded']==[]
                 and receipt['input_sha256']==SOURCE and receipt['produced_sha256']==COMPILER
                 and receipt['core_u32']==receipt['produced_bytes']==len(compiler) and len(output)==1<<20
                 and output[:len(compiler)]==compiler and pin(output)['sha256']==receipt['output_sha256']
                 and receipt['limits']['output_capacity']==receipt['limits']['workspace_bytes']==1<<20,
                 'complete original compiler generation differs: '+label)
            if label!='B1':need(receipt['artifact_sha256']==COMPILER,'compiler predecessor differs')
            generations.append(dict(label=label,receipt=receipt,source=pin(source),image=pin(product),output=pin(output)))
        report['compiler']=dict(image=pin(compiler),source=pin(source),generations=generations,qualification_transferred=False)
        original=read(args.runtime/LOADER);need(pin(original)==LOADER_PIN,'original full native loader differs')
        old=("COMPILER_SHA = '"+PRIOR+"'").encode();new=("COMPILER_SHA = '"+COMPILER+"'").encode()
        need(original.count(old)==1,'original compiler selection differs');derived=original.replace(old,new,1)
        guards=lambda raw:[ast.dump(n,include_attributes=False) for n in ast.walk(ast.parse(raw)) if isinstance(n,(ast.Assert,ast.Raise))]
        need(derived.replace(new,old,1)==original and guards(derived)==guards(original),'whole loader inverse or original guards differ')
        loader_path=args.output/'current_development_loader.py';loader_path.write_bytes(derived)
        loader=module(loader_path,read(loader_path));inputs=loader.Inputs()
        report['loader']=dict(original=LOADER_PIN,derived=pin(derived),whole_inverse_exact=True,all_original_guards_retained=True)
        author_path=args.runtime/HERE/'author_lifecycle.py';author=module(author_path,read(author_path))
        for name,raw in author.derive(args.runtime,args.hepta).items():
            need(read(args.runtime/HERE/'lifecycle-generated'/name)==raw,'whole source replay differs: '+name)
        composition=json.loads(read(args.runtime/HERE/'lifecycle-generated/root_request_lifecycle_v1_composition.json'))
        source_profile=json.loads(read(args.runtime/HERE/'lifecycle-generated/LIFECYCLE_COMPONENTS.json'))
        for name,expected in source_profile['inputs'].items():need(pin(read(args.runtime/name))==expected,'source closure differs')
        build=json.loads(read(args.daemon_build/'BUILD.json'));rows=json.loads(read(args.daemon_build/'IMAGES.json'))
        template=json.loads(read(args.daemon_build/'root-template.json'))
        need(build['schema']=='hepta.runtime.current-root-growing-request-audit-development-build.v1'
             and build['status']=='DEVELOPMENT_NATIVE_BUILD_PASS' and build['fresh_compiles']==22
             and build['complete_cold_qualified'] is False and build['original_compile_seconds']==20,
             'actual growing owner build differs')
        prefix=bytearray(base64.b64decode(template['prefix'],validate=True));pieces={}
        for role in ROLES:
            row=rows[role];raw=read(Path(row['image']));source=read(Path(row['source']))
            receipt=json.loads(read(Path(row['compile_receipt'])))
            need(pin(source)['sha256']==row['source_sha256']==receipt['input_sha256'] and pin(raw)['sha256']==row['image_sha256']==receipt['produced_sha256']
                 and receipt['artifact_sha256']==COMPILER and receipt['abi_status']==0 and receipt['source_unchanged'] is True
                 and receipt['forbidden_compiler_modules_loaded']==[],'complete actual owner component differs')
            pieces[role]=raw
        size=len(prefix)+sum(map(len,pieces.values()));struct.pack_into('<QQ',prefix,96,size,size);offset=len(prefix)
        for role in ROLES:
            hole=template['holes'][role];struct.pack_into('<I',prefix,hole,offset-hole-4)
            need(build['component_extents'][role]==dict(offset=offset,**pin(pieces[role])),'whole owner extent differs');offset+=len(pieces[role])
        executable=Path(build['actual_executable']['path']);elf=read(executable)
        need(elf==prefix+b''.join(pieces.values()),'whole native owner reconstruction differs')
        report['daemon']=dict(executable=pin(elf),build=pin(read(args.daemon_build/'BUILD.json')),complete_image_reconstructed=True,
                              fresh_compilation_by_this_gate=False)
        sys.path.insert(0,str(args.hepta))
        from tools.qualify_hia_selfhost import compile_stage
        from tests.hia_metadata_batch_native_support import MetadataAudit
        from tests.hia_request_audit_native_support import good
        for name in ('tests/hia_request_audit_native_support.py','tests/hia_metadata_batch_native_support.py'):
            need(read(args.hepta/name)==git('show',HEPTA+':'+name),'complete original observer source differs')
        source_path=args.runtime/HERE/'lifecycle-generated/root_request_lifecycle_v1.hepta'
        compiled,receipt=compile_stage(args.output,'native',compiler_path,read(source_path),flat_observer=observer)
        row=dict(source=str(source_path),source_sha256=pin(read(source_path))['sha256'],image=str(compiled),
                 image_sha256=receipt['produced_sha256'],compile_receipt=str(args.output/'native.receipt.json'))
        image=loader.Image(row,inputs);report['image']=row;print(json.dumps(dict(compiled=pin(read(compiled)))),flush=True)
        transport_author_path=args.runtime/HERE/'author_root_transport.py'
        transport_author=module(transport_author_path,read(transport_author_path))
        transport_outputs=transport_author.derive(args.runtime,args.hepta)
        for name,raw in transport_outputs.items():
            need(read(args.runtime/HERE/'root-transport-generated'/name)==raw,'whole root transport replay differs: '+name)
        profile=json.loads(transport_outputs['ROOT_TRANSPORT_COMPONENTS.json'])
        for name,expected in profile['inputs'].items():need(pin(read(args.runtime/name))==expected,'complete transport source closure differs')
        helper_path=args.runtime/HERE/'root_transport_observer.py'
        helper=module(helper_path,read(helper_path))
        for role,name in [('transport','root-transport-generated/root_request_audit_transport_v1.hepta'),
                          ('reference','root-transport-generated/growing_original_audit_transport_reference.hepta'),
                          ('legacy','transport-generated/relocated_original_audit_transport_reference.hepta')]:
            path=args.runtime/HERE/name;raw=read(path);folder=args.output/role;folder.mkdir()
            produced,receipt0=compile_stage(folder,'native',compiler_path,raw,flat_observer=observer)
            row0=dict(source=str(path),source_sha256=pin(raw)['sha256'],image=str(produced),image_sha256=receipt0['produced_sha256'],
                      compile_receipt=str(folder/'native.receipt.json'))
            transport_images[role]=loader.Image(row0,inputs)
            report.setdefault('transport_images',{})[role]=row0
            print(json.dumps(dict(compiled=role,image=pin(read(produced)))),flush=True)
        def transport_native(role,raw,out,work,label):
            before=work.read();code=transport_images[role].call(raw,out,work);value=out.read()
            key=f'{len(report["native_calls"]):05d}'
            (args.output/'calls'/(key+'.input.bin')).write_bytes(raw)
            (args.output/'calls'/(key+'.output.bin')).write_bytes(value)
            report['native_calls'].append(dict(role=role,label=label,return_word=code,input=pin(raw),output=pin(value),
                before_workspace=pin(before),after_workspace=pin(work.read()),output_capacity=out.size,workspace_bytes=work.size))
            return code,value
        def make_transport(frame,label):
            mode=word(frame,16)
            raw=b'HRATRQ01'+words(2,mode,daemon.client.fileno(),daemon.proc.pid,len(frame),daemon.fd,0)+frame
            d=helper.Driver(loader,transport_native,report,raw,label);transport_drivers.append(d);return d
        def observed_wire(label,frame,raw,row):
            daemon.count+=1;stem=f'{daemon.count:04d}-'+label
            (daemon.evidence/(stem+'.input.bin')).write_bytes(frame)
            (daemon.evidence/(stem+'.output.bin')).write_bytes(raw)
            (daemon.evidence/(stem+'.transport.json')).write_bytes(encoded(row))
            report['transport_exchanges'].append(dict(label=label,frame=pin(frame),reply=pin(raw),**row))
        def transport_query(label='query',kind=5,**kw):
            frame=daemon.history_frame(**kw) if kind==3 else daemon.frame_v2(kind=kind,**kw)
            row,raw=make_transport(bytes(frame),label).finish()
            observed_wire(label,frame,raw,row)
            need(row['status'] in (0,2) and 64<len(raw)<=65600,'actual native metadata query refused: '+label)
            expected={3:b'HIAAHO01',4:b'HIARQO02',5:b'HIAUSO02'}[kind]
            need(raw[:8]==expected and word(raw,8)==(1 if kind==3 else 2) and word(raw,16)==len(raw)
                 and word(raw,24) in (0,1) and word(raw,56)==0 and (word(raw,24)==0)==(word(raw,32)==0)
                 and word(raw,40)==word(frame,48) and word(raw,48)==word(frame,64),
                 'whole actual query response framing differs')
            text=raw[64:].decode()
            return dict(status=word(raw,24),reason=word(raw,32),slot=word(raw,40),generation=word(raw,48),text=text,
                        value=json.loads(text) if word(raw,24)==0 else None)
        class Life:
            def __init__(self,label):
                self.label=label;self.out=loader.Buffer(8192);self.work=loader.Buffer(262144);self.closed=False
                ctypes.memset(self.work.address,0,self.work.size);instances.append(self)
            def call(self,raw,label,expected=None):
                ctypes.memset(self.out.address,0xa5,self.out.size)
                before=self.work.read();code=image.call(raw,self.out,self.work);result=self.out.read();after=self.work.read()
                key=f'{len(report["native_calls"]):05d}'
                (args.output/'calls'/(key+'.input.bin')).write_bytes(raw)
                (args.output/'calls'/(key+'.output.bin')).write_bytes(result)
                report['native_calls'].append(dict(instance=self.label,label=label,return_word=code,input=pin(raw),output=pin(result),
                    before_workspace=pin(before),after_workspace=pin(after),output_capacity=self.out.size,workspace_bytes=self.work.size))
                if expected is not None:need(code==expected,'native return differs: '+label)
                if code<0xffff0000:
                    need(128<=code<=8192 and result[:8]==b'HRALFR01' and code==128+word(result,16),
                         'complete native lifecycle output extent differs')
                    need(result[112:128]==bytes(16) and result[code:]==bytes(8192-code),'native output reserved/tail differs')
                return code,result[:code] if code<0xffff0000 else result
            def close(self):
                if not self.closed:self.out.close();self.work.close();self.closed=True
        daemon=MetadataAudit(args.output/'state',executable,args.output/'wire')
        frame=daemon.frame(0);frame[:8]=b'HRAAUD02';good(daemon.exchange('root-prepare',frame))
        daemon.lease(0)  # The process-owned metadata capability has its own lease.
        path=os.fsencode(daemon.root);owner=b'HROWR001'+words(0)+b'a'*64
        def request(tool,slot,generation,target=b'',who=owner):
            tool=tool.encode() if isinstance(tool,str) else tool
            context=b'PRACTX01'+words(2,daemon.rootfd,daemon.fd,slot,os.getpid(),generation,daemon.controller,len(path),0,0,0,0,1,0,0)+path
            return b'HRALFQ01'+words(1,1,len(context),len(tool),len(target),80,0)+context+who+tool+target
        def command(operation,*arguments,payload=b''):
            fields=(1,operation,*arguments);need(len(fields)<=7,'private command header overflow')
            return b'HRALFQ01'+words(*fields,*([0]*(7-len(fields))))+payload
        def exchange(label,wire):
            row,raw=make_transport(wire,label).finish()
            observed_wire(label,wire,raw,row)
            need(len(raw)==512 and raw[:8]==b'HIAAUO01' and row['status'] in (0,1),
                 'actual native ordinary exchange did not preserve complete daemon reply')
            fields=struct.unpack_from('<15Q',raw,8)
            response={'phase':fields[1],'status':fields[2],'reason':fields[3],
                'id':raw[128:192].decode() if fields[4] else None,'hot':fields[5],
                'accepted':fields[6]+(fields[7]<<64),'elapsed_present':fields[8],'elapsed':fields[9],
                'slot':fields[10],'generation':fields[11],'error':raw[192:192+fields[12]].decode(),
                'daemon_rc':daemon.proc.poll() if os.getpid()==daemon.controller else None}
            need((row['status']==0)==(response['status']==0),'native transport changed real admission durability')
            return response,raw
        # Every canonical name and its original readonly hint is executed.
        for row0 in composition['catalog']:
            name=row0['name'];life=Life('catalog-'+name);code,value=life.call(request(name,0,1),'classify')
            need(word(value,40)==row0['ordinal'] and word(value,48)==row0['flags'],'canonical policy differs: '+name)
            expected_action=6 if row0['metadata_exempt'] else 1
            need(word(value,8)==expected_action,'metadata self-admission exemption differs')
            if not row0['metadata_exempt']:
                need(value[128:]==daemon.frame(1,0,1,tool=name),'complete original admission frame differs: '+name)
            report['classifications'].append(dict(name=name,ordinal=row0['ordinal'],flags=row0['flags'],action=expected_action,
                                                   actual_audit_admission=False));life.close()
        for ordinal,name in enumerate([b'',b'not_a_tool',b'file_info\0',b'File_info',b'request_history_',b'\xff',b'x'*65536]):
            life=Life('unknown-'+str(ordinal));_,value=life.call(request(name,0,1),'unknown-canonical')
            need(word(value,40)==word(value,48)==0 and value[128:]==daemon.frame(1,0,1,tool='_unknown_tool'),
                 'unknown canonical tool/frame differs');life.close()
        generation=1000;total=0;active=[]
        def begin(tool,slot):
            nonlocal generation,total
            generation+=1;daemon.lease(slot);life=Life('admit-'+str(generation))
            _,value=life.call(request(tool,slot,generation),'begin');need(word(value,8)==1,'ordinary begin did not emit an actual packet')
            name=tool if any(x['name']==tool for x in composition['catalog']) else '_unknown_tool'
            need(value[128:]==daemon.frame(1,slot,generation,tool=name),'native begin differs from complete original encoder')
            result,raw=exchange('life-begin',value[128:]);good(result);total+=1
            _,admitted=life.call(command(2,512,payload=raw),'actual-begin-response')
            need(word(admitted,8) in (8,10) and admitted[128:]==raw,'actual complete admission reply not preserved')
            record=(daemon.root/'request-audit'/(result['id']+'.json')).read_bytes();parsed=json.loads(record)
            need(parsed['state']=='unknown' and parsed['elapsed_ms'] is None and parsed['tool_name']==name,
                 'complete durable Unknown did not precede dispatch permission')
            report['ordinary_admissions'].append(dict(tool=name,slot=slot,generation=generation,response=result,
                durable_record=pin(record),lifecycle_action=word(admitted,8),unknown_durable_before_dispatch=True))
            return life,result,word(admitted,8)
        counts={'completed':0,'failed':0,'unknown':0}
        def complete(item,flags):
            life,ticket,admission=item;need(admission==10,'result admission must precede dispatch')
            cancelled,full,is_error,visible=flags
            expected='unknown' if cancelled else 'completed' if full and not is_error else 'failed' if not visible or any(
                x['name']==report['ordinary_admissions'][next(i for i,x in enumerate(report['ordinary_admissions']) if x['generation']==ticket['generation'])]['tool']
                and x['read_only'] for x in composition['catalog']) else 'unknown'
            state={'unknown':0,'completed':1,'failed':2}[expected]
            _,planned=life.call(command(3,*flags),'actual-outcome-classification');need(word(planned,8)==3,'ordinary completion packet absent')
            reference=b'HIAAUF01'+words(1,2,128,state,ticket['slot'],ticket['generation'],os.getpid())+ticket['id'].encode()
            need(planned[128:]==reference,'whole original completion packet/classification differs')
            result,raw=exchange('life-finish',planned[128:]);good(result)
            _,done=life.call(command(4,512,payload=raw),'actual-finish-response');need(word(done,8)==4 and word(done,80)==1 and done[128:]==raw,
                 'actual durable completion acknowledgement differs')
            record=json.loads((daemon.root/'request-audit'/(ticket['id']+'.json')).read_bytes())
            need(record['state']==expected,'actual durable record classification differs')
            life.call(command(3,*flags),'duplicate-completion-refused',INVALID)
            report['completions'].append(dict(slot=ticket['slot'],generation=ticket['generation'],flags=list(flags),
                expected_state=expected,actual_state=record['state'],response=result))
            counts[expected]+=1;daemon.release(ticket['slot']);life.close()
        for slot in range(1,68):active.append(begin('file_info',slot))
        observed=good(transport_query(label='lifecycle-67-active',kind=5,gen=900001))
        need(observed['value']['active']==67 and observed['value']['total_requests']==67,'ordinary root lifecycle capacity differs')
        report['maximum_simultaneously_active']=67;report['observations'].append(observed)
        for item in active:complete(item,(0,1,0,1))
        active.clear()
        for tool in ('file_info','binary_write','not_a_tool'):
            for flags in itertools.product((0,1),repeat=4):complete(begin(tool,1),flags)
        # Physical retention remains pending; no success is invented for it.
        for tool in ('host_list','host_health','effective_config'):
            life,ticket,action=begin(tool,1);need(action==8,'eligible dispatch escaped result-admission continuation')
            life.call(command(3,0,1,0,1),'dispatch-before-result-admission-refused',INVALID)
            _,failed=life.call(command(5,1),'private-result-admission-failure-control')
            need(word(failed,8)==11,'result-admission failure did not refuse dispatch')
            life.call(command(3,0,1,0,1),'dispatch-after-result-admission-failure-refused',INVALID)
            report['controls'].append(dict(label='mandatory-result-admission-'+tool,actual_durable_audit_admission=True,
                physical_result_storage_executed=False,private_result_admission_failure_control=True,dispatch_permitted=False))
            daemon.release(1);life.close();counts['unknown']+=1
            good(transport_query(label='retention-refusal-observe-'+tool,kind=5,gen=910000+total))
        # A real lost lease makes completion non-durable without a replay plan.
        life,ticket,action=begin('file_info',2);daemon.release(2)
        _,planned=life.call(command(3,0,1,0,1),'completion-after-actual-lease-loss')
        result,raw=exchange('life-lost-lease-finish',planned[128:]);need(result['status']!=0 and result['reason']==29,'actual lost lease unexpectedly finished')
        _,done=life.call(command(4,512,payload=raw),'actual-failed-completion-response')
        need(word(done,8)==4 and word(done,80)==0 and done[128:]==raw,'failed completion was changed into durable success')
        report['controls'].append(dict(label='actual-completion-durability-failure',response=result,no_dispatch_replay_action=True))
        counts['unknown']+=1;life.close()
        # Actual destruction drops custody; notification cancellation above still
        # went through normal finish with Unknown classification.
        life,ticket,action=begin('file_info',3)
        _,dropped=life.call(command(7),'actual-future-drop');need(word(dropped,8)==5,'future drop did not request lease release')
        daemon.release(3);life.call(command(3,0,1,0,1),'finish-after-drop-refused',INVALID);life.close();counts['unknown']+=1
        current=good(transport_query(label='lifecycle-final',kind=5,gen=999999))
        need(current['value']['active']==0 and current['value']['total_requests']==total,'final actual lifecycle totals differ')
        for key,value in counts.items():need(current['value'][key]==value,'final native classification total differs: '+key)
        report['observations'].append(current)
        # Invalid private headers cannot write the caller's output.
        sample=request('file_info',0,7777)
        bad=[('signature',b'BADMAGIC'+sample[8:]),('version',changed(sample,8,2)),
             ('context-version',changed(sample,72,1)),('slot-overflow',changed(sample,96,author.MAX_SLOTS)),
             ('zero-generation',changed(sample,112,0)),('context-ready',changed(sample,168,0)),
             ('reserved',changed(sample,56,1)),('short-context',changed(sample,24,128)),
             ('trailing',sample+b'x'),('owner-status',changed(sample,64+word(sample,24)+8,1))]
        for label,raw in bad:
            life=Life('invalid-'+label);code,value=life.call(raw,'private-boundary-'+label,INVALID)
            need(value==b'\xa5'*8192,'invalid private input changed caller output');life.close()
            report['controls'].append(dict(label='private-boundary-'+label,return_word=code,no_output_write=True))
        # Cancel after the actual native send: its old reply remains on the
        # shared socket and must be drained above the former slot bound.
        daemon.lease(65)
        dropped_life=Life('cancelled-high-slot-begin')
        _,pending=dropped_life.call(request('file_info',65,960001),'construct-cancelled-begin')
        cancelled=make_transport(pending[128:],'cancel-high-slot-begin')
        while cancelled.state(0)!=26:cancelled.step()
        cancelled.step(cancel=True);cancel_row,cancel_raw=cancelled.finish()
        need(cancel_row['status']==3 and cancel_raw==b'','cancelled begin exposed a success response')
        observed_wire('cancel-high-slot-begin',pending[128:],cancel_raw,cancel_row)
        after_cancel=good(transport_query(label='observe-actual-cancelled-admission',kind=5,gen=960002))
        need(after_cancel['value']['total_requests']==total+1 and after_cancel['value']['active']==1,
             'real cancelled send was not admitted before lease release')
        dropped_life.call(command(7),'destroy-cancelled-begin');daemon.release(65);dropped_life.close()
        total+=1;counts['unknown']+=1
        daemon.lease(66)
        good(transport_query(label='drain-high-slot-ordinary-response',kind=3,slot=66,gen=960003))
        stale_history=bytes(daemon.history_frame(slot=66,gen=960004))
        cancelled_history=make_transport(stale_history,'cancel-high-slot-history')
        while cancelled_history.state(0)!=26:cancelled_history.step()
        cancelled_history.step(cancel=True);cancel_row,cancel_raw=cancelled_history.finish()
        need(cancel_row['status']==3 and cancel_raw==b'','cancelled history exposed a body')
        observed_wire('cancel-high-slot-history',stale_history,cancel_raw,cancel_row)
        complete(begin('file_info',67),(0,1,0,1));daemon.release(66)
        need(len(report['high_slot_stale_packet_drains'])==2
             and {x['magic'] for x in report['high_slot_stale_packet_drains']}=={'HIAAUO01','HIAAHO01'},
             'both actual high-slot stale response families must be drained')
        expired=transport_query(label='original-expired-total-deadline',kind=4,gen=960005,
                                entered_ns=time.monotonic_ns()-4*10**9)
        need(expired['status']==1 and expired['reason']==37 and expired['text']==
             'archive metadata query total deadline exceeded; repeat only the metadata query',
             'original total query deadline or refusal text changed')
        sample=bytes(daemon.frame(1,0,970001,tool='file_info'))
        valid=b'HRATRQ01'+words(2,1,daemon.client.fileno(),daemon.proc.pid,len(sample),daemon.fd,0)+sample
        malformed=[('private-version',changed(valid,8,1)),('kind-zero',changed(valid,16,0)),
            ('kind-six',changed(valid,16,6)),('reserved',changed(valid,56,1)),('audit-descriptor',changed(valid,48,0)),
            ('slot-address-overflow',changed(valid,112,transport_author.MAX_SLOTS)),
            ('zero-generation',changed(valid,128,0)),('packet-length',changed(valid,88,word(valid,88)+1)),
            ('empty-name',changed(valid,152,0)),('bad-owner',valid[:192]+b'X'+valid[193:]),
            ('truncated',valid[:-1]),('trailing',valid+b'x')]
        for label,raw in malformed:
            out,work=loader.Buffer(256),loader.Buffer(262144)
            try:
                ctypes.memset(out.address,0xa5,256);ctypes.memset(work.address,0,work.size)
                code,value=transport_native('transport',raw,out,work,'transport-boundary-'+label)
                need(code==INVALID and value==b'\xa5'*256,'malformed private transport emitted a plan or wrote output')
                report['controls'].append(dict(label='transport-boundary-'+label,return_word=code,output_unchanged=True))
            finally:out.close();work.close()
        for label,capacity,workspace in [('short-output',255,262144),('long-output',257,262144),
                                         ('short-workspace',256,262143),('long-workspace',256,262145)]:
            out,work=loader.Buffer(capacity),loader.Buffer(workspace)
            try:
                ctypes.memset(out.address,0xa5,capacity);ctypes.memset(work.address,0,workspace)
                code,value=transport_native('transport',valid,out,work,'transport-'+label)
                need(code==0xfffffffe and value==b'\xa5'*capacity,'private transport capacity guard changed')
                report['controls'].append(dict(label='transport-'+label,return_word=code,output_unchanged=True))
            finally:out.close();work.close()
        final_native=good(transport_query(label='unified-transport-final',kind=5,gen=9999999))
        need(final_native['value']['active']==0 and final_native['value']['total_requests']==total,
             'final native transport total differs')
        for key,value in counts.items():need(final_native['value'][key]==value,'final native transport classification differs')
        report['observations'].append(final_native)
        report.update(actual_mechanical_actions=len(report['mechanical_actions']),
            complete_reference_step_comparisons=len(report['reference_comparisons']),
            ordinary_begin_finish_and_queries_all_native_transport=True,original_query_seconds=3,
            original_deadline_preserved=True,actual_cancelled_admission_count=1,
            legacy_history_same_process_serialization_required=True)
        daemon.close();need(daemon.proc.returncode==0 and (args.output/'wire/stderr.log').read_bytes()==b'','native audit owner did not exit cleanly')
        report.update(status='PASS',actual_ordinary_admissions=total,actual_ordinary_completions=len(report['completions']),
            actual_native_calls=len(report['native_calls']),frozen_canonical_tools=len(report['classifications']),
            complete_original_begin_and_finish_frames_equal=True,actual_complete_daemon_responses_consumed=True,
            required_result_admission_never_skipped=True,actual_final_counts=counts)
    except BaseException as exc:
        report.update(status='FAIL',exception=repr(exc),traceback=traceback.format_exc());raise
    finally:
        for instance in instances:instance.close()
        for driver in transport_drivers:driver.close()
        for native_image in transport_images.values():native_image.close()
        if image is not None:image.close()
        if daemon is not None and daemon.proc.poll() is None:daemon.close()
        report['elapsed_ns']=time.monotonic_ns()-started
        report['source_captures']={str(path):pin(raw) for path,raw in captures.items()}
        for path,raw in captures.items():
            if path.exists() and path.read_bytes()!=raw:report['status']='FAIL';report.setdefault('terminal_source_changes',[]).append(str(path))
        save()
    print(json.dumps({key:report[key] for key in ('status','actual_ordinary_admissions','actual_ordinary_completions',
        'actual_native_calls','frozen_canonical_tools','maximum_simultaneously_active')},sort_keys=True))

if __name__=='__main__':main()
