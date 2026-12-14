#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay a sealed 70-request corpus through three fixed native HIA images."""
import argparse,hashlib,json,struct,subprocess,sys,tarfile
from pathlib import Path,PurePosixPath
PIN=lambda b:{'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
U=lambda b,n:struct.unpack_from('<Q',b,n)[0]
def need(value,message):
    if not value:raise AssertionError(message)
def safe_path(root,name):
    p=PurePosixPath(name)
    need(not p.is_absolute() and '..' not in p.parts and '.' not in p.parts and str(p)==name,'unsafe relative path')
    result=root.joinpath(*p.parts);need(result.resolve().is_relative_to(root.resolve()),'path escaped root');return result
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,'run -I -B')
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('hepta','framer-package','stage1-package','stage2-package','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();here=Path(__file__).resolve().parent
    a.hepta=a.hepta.resolve(strict=True);a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes();pin=PIN(raw)
        need(path not in captured or captured[path]==pin,'input changed');captured[path]=pin;return raw
    inputs=json.loads(read(here/'REPLAY_INPUTS.json'))
    for name,pin in inputs['files'].items():need(PIN(read(safe_path(here,name)))==pin,'sealed input '+name)
    need('replay_three_stage.py' in inputs['files'],'recipe pin missing')
    original=json.loads(read(here/'evidence/qualification.json'))
    need(original['status']=='PASS' and original['case_count']==70 and original['native_calls']==210
         and original['actual_original_rust_calls']==70,'original full gate')
    deps=json.loads(read(here/'HEPTA_LEDGER_INPUTS.json'))
    need(deps['commit']=='09b54a915d22d268cb8912600b91783923da9c87' and len(deps['files'])==57,'official revision')
    for name,row in deps['files'].items():need(PIN(read(safe_path(a.hepta,name)))==row['identity'],'official input '+name)
    components=json.loads(read(here/'COMPONENTS.json'));programs={}
    need([r['name'] for r in components]==['framer','stage1','stage2'],'three stages')
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    packages={'framer':a.framer_package.resolve(strict=True),'stage1':a.stage1_package.resolve(strict=True),'stage2':a.stage2_package.resolve(strict=True)}
    for component,prior in zip(components,original['components']):
        name=component['name'];root=packages[name]
        for field in ('name','source','image','probe_sha256','format'):need(component[field]==prior[field],'original component identity')
        source_path=safe_path(root,component['source_file']);image_path=safe_path(root,component['image_file']);probe_path=safe_path(root,component['probe_file'])
        source=read(source_path);need(PIN(source)==component['source'] and PIN(read(image_path))==component['image'],'fixed source/image')
        need(PIN(read(probe_path))['sha256']==component['probe_sha256'],'fixed observer')
        build=json.loads(read(here/component['build_file']));need(build['status']=='PASS' and build['source']==component['source'] and build['image']==component['image'],'retained qualified build')
        component['resolved_image']=str(image_path);component['resolved_probe']=str(probe_path)
        program=assemble_program(source);programs[name]=(program,program.as_dict()['functions'][0],component)
    table=json.loads(read(here/'evidence/ARCHIVES.json'));archive=table['archives']['cases'];temporary=a.output/'cases.tar.gz'
    digest=hashlib.sha256();size=0
    with temporary.open('xb') as f:
        for name,pin in archive['parts'].items():
            raw=read(safe_path(here,name));need(PIN(raw)==pin,'archive part');f.write(raw);digest.update(raw);size+=len(raw)
    need({'bytes':size,'sha256':digest.hexdigest()}==archive['identity'],'complete archive')
    reference=a.output/'reference';reference.mkdir();seen={}
    with tarfile.open(temporary,'r|gz') as t:
        for member in t:
            need(member.isfile() and member.name not in seen and member.name in archive['members'],'unexpected archive member')
            target=safe_path(reference,member.name);raw=t.extractfile(member).read()
            need(member.size==len(raw) and PIN(raw)==archive['members'][member.name],'archive member identity')
            target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw);seen[member.name]=PIN(raw)
    need(seen==archive['members'],'archive inventory differs');temporary.unlink()
    cases=original['cases'];observations={row['directory']:row for row in original['native_observations']}
    need(len(cases)==70 and len(observations)==210,'reference observations')
    result_rows=[];native_rows=[]
    def observe(stage,data,reference_dir,target_dir,expected):
        program,entry,component=programs[stage];target_dir.mkdir()
        wanted=(reference_dir/'output.bin').read_bytes();work_expected=(reference_dir/'workspace.bin').read_bytes()
        need(PIN(data)==expected['input'] and PIN(wanted)==expected['output'] and PIN(work_expected)==expected['workspace'],'reference buffer identity')
        need(PIN((reference_dir/'stdout.log').read_bytes())==expected['receipt'],'original receipt identity')
        capacity=len(wanted);workspace=len(work_expected);(target_dir/'input.bin').write_bytes(data)
        request={'format':component['format'],'source':str(target_dir/'input.bin'),'source_sha256':PIN(data)['sha256'],
                 'image':component['resolved_image'],'image_sha256':component['image']['sha256'],'capacity':capacity,'workspace_size':workspace,
                 'output':str(target_dir/'output.bin'),'workspace':str(target_dir/'workspace.bin')}
        (target_dir/'request.json').write_text(json.dumps(request,sort_keys=True,indent=2)+'\n')
        child=subprocess.run([sys.executable,'-I','-B',component['resolved_probe'],str(target_dir/'request.json')],capture_output=True,timeout=45)
        (target_dir/'stdout.log').write_bytes(child.stdout);(target_dir/'stderr.log').write_bytes(child.stderr)
        need(child.returncode==0 and not child.stderr,('native observer',stage,child.returncode,child.stderr.decode(errors='replace')))
        receipt=json.loads(child.stdout);out=(target_dir/'output.bin').read_bytes();work=(target_dir/'workspace.bin').read_bytes()
        need(receipt['abi_status']==0 and receipt['core_u32']==receipt['result_u64']==expected['code'],'native code')
        need(out==wanted and work==work_expected,'complete current/retained native buffers')
        need(receipt['readonly_source'] and receipt['source_unchanged'] and receipt['inaccessible_buffer_boundary_pages']
             and receipt['forbidden_compiler_modules_loaded']==[] and not receipt['compiler_qualification_granted']
             and not receipt['production_loader_admitted'],'native isolation')
        need(receipt['runner_sha256']==component['probe_sha256'] and receipt['artifact_sha256']==component['image']['sha256']
             and receipt['input_sha256']==PIN(data)['sha256'] and receipt['output_sha256']==PIN(out)['sha256']
             and receipt['workspace_sha256']==PIN(work)['sha256'],'receipt identities')
        if stage=='framer':need(receipt['sealed_read_execute_image'],'flat image seal')
        else:need(receipt['sealed_elf_bytes'] and receipt['elf']['undefined_symbols']==['calloc','free'],'closed owned image')
        complete=False;ledger=None;budget=None
        if expected['vm_attempted']:
            roots=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b'\xa5'*capacity)),_Owner(-3,bytearray(b'\x5a'*workspace))]
            machine=_Machine(program,10000000,128<<20,None,128)
            try:values=machine.invoke(entry,[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)])
            except HIAProgramBudgetExceeded as exc:
                need(exc.code=='steps' and machine.steps==10000001,'unexpected VM budget')
                budget={'code':exc.code,'message':str(exc)}
                ledger=machine.report('f0','budget_exceeded',error=exc,external_roots=tuple(roots))
                (target_dir/'partial-VM-output.bin').write_bytes(roots[1].data)
                (target_dir/'partial-VM-workspace.bin').write_bytes(roots[2].data)
            else:
                need(len(values)==1 and values[0]==expected['code'] and bytes(roots[1].data)==out and bytes(roots[2].data)==work,'complete native/VM buffers')
                ledger=machine.report('f0','returned',values=values,external_roots=tuple(roots));r=ledger['resources']
                need(not machine.owners and not machine.chains and r['live_owners']==r['live_local_loans']==0 and r['allocations']==r['frees'],'ownership ledger')
                complete=True
            need(bytes(roots[0].data)==data,'VM source drift')
            encoded=(json.dumps(ledger,sort_keys=True,indent=2)+'\n').encode();(target_dir/'VM.json').write_bytes(encoded)
            need(encoded==(reference_dir/'VM.json').read_bytes() and PIN(encoded)==expected['vm_ledger'],'identical original official ledger')
            if budget:
                for suffix in ('output','workspace'):need((target_dir/('partial-VM-'+suffix+'.bin')).read_bytes()==(reference_dir/('partial-VM-'+suffix+'.bin')).read_bytes(),'identical budget partial buffer')
        need(complete==expected['complete_native_vm'] and budget==expected['vm_budget_exclusion'],'VM selection or result changed')
        row={'directory':target_dir.relative_to(a.output).as_posix(),'stage':stage,'input':PIN(data),'output':PIN(out),'workspace':PIN(work),
             'code':expected['code'],'receipt':PIN(child.stdout),'vm_attempted':expected['vm_attempted'],'complete_native_vm':complete,
             'vm_budget_exclusion':budget,'vm_ledger':None if ledger is None else PIN((target_dir/'VM.json').read_bytes()),
             'vm_steps':None if ledger is None else ledger['steps'],'actual_retained_native_buffers_equal':True}
        native_rows.append(row);return out,work,row
    current=None
    try:
        for index,case in enumerate(cases):
            current=case['id'];old=safe_path(reference,current);d=safe_path(a.output/'cases',current);d.mkdir(parents=True)
            raw=(old/'worker-request.json').read_bytes();need(PIN(raw)==case['raw_request'],'raw WorkerRequest fixture')
            need(raw==(old/'framer/input.bin').read_bytes(),'raw bytes entered framer')
            rust=(old/'oracle.stdout').read_bytes();need(PIN(rust)==case['original_response'],'actual original Rust envelope')
            need(PIN((old/'oracle.stdin').read_bytes())==case['original_request'],'actual original Rust request')
            body=json.loads(rust);code=case['report_code'];report=b''
            if code==0:
                envelope=rust.rstrip(b'\r\n');prefix=b'{"ok":true,"report":'
                need(body['ok'] and envelope.startswith(prefix) and envelope.endswith(b'}'),'original success envelope')
                report=envelope[len(prefix):-1];need(report==(old/'original-report.json').read_bytes() and PIN(report)==case['original_report'],'unaltered original serialization')
            else:
                errors={16:'source-map offset exceeds selected collection',17:'source-map query has more than 256 coincident mappings',18:'source-map response exceeds 1 MiB; reduce the selected page'}
                need(body['ok'] is False and body['error']==errors[code],'retained actual Rust report refusal')
            out0,_,r0=observe('framer',raw,old/'framer',d/'framer',observations[current+'/framer'])
            need(out0[:8]==b'HSRQ0001','actual HSRQ marker');hsrq=out0[:128+U(out0,24)+U(out0,64)]
            need(PIN(hsrq)==case['actual_hsrq'] and hsrq==(old/'stage1/input.bin').read_bytes(),'actual HSRQ transport')
            out1,_,r1=observe('stage1',hsrq,old/'stage1',d/'stage1',observations[current+'/stage1'])
            need(out1[:8]==b'HSIX0001','actual HSIX marker');hsix=out1[:U(out1,16)]
            need(PIN(hsix)==case['actual_hsix'] and hsix==(old/'stage2/input.bin').read_bytes(),'actual full HSIX transport')
            out2,work2,r2=observe('stage2',hsix,old/'stage2',d/'stage2',observations[current+'/stage2'])
            if code==0:need(out2[:8]==b'HSRJ0001' and U(out2,16)==len(report) and out2[32:32+len(report)]==report,'actual native report JSON')
            else:need(work2[:8]==b'HSPERR01' and U(work2,8)==9 and U(work2,16)==code,'actual native structured report refusal')
            result_rows.append({'id':current,'report_code':code,'actual_hsrq':PIN(hsrq),'actual_hsix':PIN(hsix),
                'retained_original_response':case['original_response'],'all_stage_vm_complete':all(r['complete_native_vm'] for r in (r0,r1,r2)),
                'actual_native_bytes_only_between_stages':True,'original_error_prose_encoded_by_hia':False})
            if (index+1)%10==0:print(json.dumps({'completed_cases':index+1,'native_calls':len(native_rows)}),flush=True)
    except BaseException as exc:
        (a.output/'FAILURE.json').write_text(json.dumps({'status':'FAIL','case':current,'error':repr(exc),'completed_cases':result_rows,'observations':native_rows},sort_keys=True,indent=2)+'\n');raise
    loaded={}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                rel=path.relative_to(a.hepta).as_posix();pin=PIN(read(path));need(rel in deps['files'] and pin==deps['files'][rel]['identity'],'undeclared official module');loaded[rel]=pin
    for path,pin in captured.items():need(PIN(path.read_bytes())==pin,'terminal input drift')
    result={'schema':'hepta.runtime.source-map-three-native-images.portable-replay.v1','status':'PASS','case_count':70,'native_calls':len(native_rows),
        'actual_original_rust_calls':0,'retained_original_rust_responses':70,'complete_native_vm_calls':sum(r['complete_native_vm'] for r in native_rows),
        'original_vm_ledger_checks':sum(r['vm_ledger'] is not None for r in native_rows),'all_three_vm_complete_cases':sum(r['all_stage_vm_complete'] for r in result_rows),
        'original_qualification':PIN(read(here/'evidence/qualification.json')),'recipe':PIN(read(Path(__file__))),
        'replay_inputs':PIN(read(here/'REPLAY_INPUTS.json')),'components':components,'official_manifest':PIN(read(here/'HEPTA_LEDGER_INPUTS.json')),
        'loaded_official_inputs':loaded,'cases':result_rows,'native_observations':native_rows,
        'vm_limits_per_image':{'steps':10000000,'heap_bytes':134217728,'call_depth':128},'compiler_invoked':False,
        'actual_native_bytes_only_between_stages':True,'host_semantic_rows_hashes_content_indexes_or_report':False,
        'source_image_or_guards_changed':False,'original_error_prose_encoded_by_hia':False,'all_domain_worker_request_replacement_qualified':False,
        'public_route_registered':False,'production_qualified':False,'whole_runtime_replaced':False,'old_stack_removal_qualified':False}
    need(result['native_calls']==210 and result['complete_native_vm_calls']==162 and result['original_vm_ledger_checks']==169 and result['all_three_vm_complete_cases']==50,'same full corpus')
    (a.output/'RESULT.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('status','case_count','native_calls','actual_original_rust_calls','retained_original_rust_responses','complete_native_vm_calls','original_vm_ledger_checks','all_three_vm_complete_cases')}),flush=True)
if __name__=='__main__':main()
