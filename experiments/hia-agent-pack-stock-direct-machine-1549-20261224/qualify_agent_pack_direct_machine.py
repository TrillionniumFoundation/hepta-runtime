#!/usr/bin/env python3
"""Direct stock HIA machine-code examples; isolated valid scalar calls only."""
import argparse,ctypes,gzip,hashlib,json,os,platform,resource,struct,subprocess,sys,time
from pathlib import Path
CORE='50fa70272c8f5528172b644b21d3d5630890e451';TREE='7525e5bbc2edd81efe5c127950244954aa06df04';RT='4544be62643af7116c2a59a588f685dd0dfafa7e';PACK='46102e083e219838f34335c911e8729bd9bd7b47';PTREE='a7192d32350a0988233459da921ac4139082c2bd';PREFIX='experiments/hia-agent-only-cold-discovery-pack-1549-20261224/'
FILES=('01_add_u32_v8.hepta','02_affine_u64_v8.hepta','03_branch_distance_v9.hepta','04_call_helper_v9.hepta','05_checked_u8_v9.hepta')
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def require(ok,why):
    if not ok:raise ValueError(why)
def git(r,*args):return subprocess.check_output(['git','-C',str(r),*args])
def sections(raw,machine,etype):
    # Independent minimal ELF64 little-endian parser. Not the HIA inspector.
    require(len(raw)>=64 and raw[:6]==b'\x7fELF\x02\x01','not ELF64 little endian')
    require(struct.unpack_from('<2H',raw,16)==(etype,machine),'ELF type/machine differs')
    shoff=struct.unpack_from('<Q',raw,40)[0];ents,num,strings=struct.unpack_from('<3H',raw,58)
    require(ents==64 and 0<strings<num<4096 and shoff+ents*num<=len(raw),'invalid ELF section table extent')
    values=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+ents*i) for i in range(num)]
    def data(i):
        v=values[i];require(v[4]+v[5]<=len(raw),'section data outside file');return raw[v[4]:v[4]+v[5]]
    def string(table,off):
        require(0<=off<len(table),'string offset outside table');end=table.find(b'\0',off);require(end>=off,'unterminated section/symbol name');return table[off:end].decode('ascii')
    names=[string(data(strings),v[0]) for v in values];require(names.count('.text')==1,'unique text section required');return values,names,data,string

def inspect_object(raw,machine):
    vals,names,data,string=sections(raw,machine,1);idx=names.index('.text');v=vals[idx];require(v[2]&4 and not v[2]&1 and v[5]>0,'text must be executable and non-writable');return data(idx),{'ELF_type':'ET_REL','ELF_machine':machine,'text':pin(data(idx)),'text_section_flags':v[2],'section_count':len(names)}

def inspect_shared_symbol(raw,name):
    vals,names,data,string=sections(raw,62,3);require(names.count('.dynsym')==1,'dynamic symbol section required');idx=names.index('.dynsym');v=vals[idx];require(v[9]==24 and v[5]%24==0 and 0<v[6]<len(vals),'invalid dynamic symbol table');strtab=data(v[6]);rows=[]
    symtab=data(idx)
    for off in range(0,len(symtab),24):
        name_off,info,other,section,value,size=struct.unpack_from('<IBBHQQ',symtab,off)
        if name_off and string(strtab,name_off)==name and section!=0:rows.append((info,section,value,size))
    require(len(rows)==1,'exact exported function symbol not unique '+name);info,section,value,size=rows[0];require(info&15==2 and names[section]=='.text' and size>0,'export must be a defined sized text function');s=vals[section];require(value>=s[3] and value-s[3]+size<=s[5],'symbol extent outside text section');payload=data(section)[value-s[3]:value-s[3]+size];return payload,{'export':name,'size':size,'text_offset':value-s[3],'symbol_bytes':pin(payload),'shared_text':pin(data(section)),'ELF_type':'ET_DYN','ELF_machine':62}

def child(request):
    # Bounded disposable scalar test process; never loads a service or owner.
    cfg=json.loads(Path(request).read_bytes());resource.setrlimit(resource.RLIMIT_CPU,(8,8));resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20));resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    path=Path(cfg['shared']).resolve(strict=True);raw=path.read_bytes();require(pin(raw)==cfg['shared_pin'],'shared input bytes differ');payload,description=inspect_shared_symbol(raw,cfg['entry']);require(pin(payload)==cfg['symbol_pin'],'actual expected shared symbol differs')
    library=ctypes.CDLL(str(path));fn=getattr(library,cfg['entry']);types={'u8':ctypes.c_uint8,'u32':ctypes.c_uint32,'u64':ctypes.c_uint64};fn.argtypes=[types[t] for t in cfg['params']];fn.restype=types[cfg['result_type']];pointer=ctypes.cast(fn,ctypes.c_void_p).value;require(type(pointer) is int and pointer>0,'loaded function missing');loaded=ctypes.string_at(pointer,len(payload));require(loaded==payload,'actual loaded machine symbol bytes differ from exact linked ELF')
    perms=None
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields=line.split(maxsplit=5);begin,end=[int(z,16) for z in fields[0].split('-')]
        if begin<=pointer and pointer+len(payload)<=end:perms=fields[1];break
    require(perms is not None and perms[0]=='r' and perms[2]=='x' and perms[1]!='w','loaded function is not readonly executable mapping')
    results=[fn(*args) for args in cfg['arguments']];require(ctypes.string_at(pointer,len(payload))==payload and path.read_bytes()==raw,'actual source-derived image changed during calls')
    print(json.dumps({'actual_results':results,'actual_calls':len(results),'loaded_symbol_pre_post':pin(loaded),'loaded_symbol_exact':True,'loaded_mapping_permissions':perms,'linked_file_pre_post':pin(raw),'arguments_sha256':pin(json.dumps(cfg['arguments'],separators=(',',':')).encode())},sort_keys=True),flush=True)

def oracle(filename,args):
    a,b=args
    if filename==FILES[0]:return (a+b)&0xffffffff
    if filename==FILES[1]:return (3*a+b)&0xffffffffffffffff
    if filename==FILES[2]:return abs(a-b)
    if filename==FILES[3]:return (3*a+b)&255
    return a+b if a+b<=255 else None

def main():
    p=argparse.ArgumentParser();p.add_argument('--hepta',type=Path);p.add_argument('--runtime',type=Path);p.add_argument('--output',type=Path);p.add_argument('--child',type=Path);a=p.parse_args()
    if a.child:child(a.child);return
    core,rt,out=a.hepta.resolve(strict=True),a.runtime.resolve(strict=True),a.output.absolute();require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(core) and not out.is_relative_to(rt),'fresh output required');require(git(core,'rev-parse','HEAD').decode().strip()==CORE and git(core,'rev-parse','HEAD^{tree}').decode().strip()==TREE,'exact core required');require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(rt,'rev-parse',PACK+'^{tree}').decode().strip()==PTREE,'exact Runtime source pack required');require(not git(core,'status','--short') and not git(rt,'status','--short'),'source clean required');require(platform.system()=='Linux' and platform.machine().lower() in ('x86_64','amd64'),'actual Linux x86-64 host required')
    sys.path.insert(0,str(core));from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,emit_assembly_machine_with_map,compile_program_machine,HIAProgramNativeRejected
    from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct,compile_program_aarch64_direct
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope();deps=json.loads(git(rt,'show',PACK+':'+PREFIX+'DEPENDENCIES.json'));require(deps['exact_hepta_commit']==CORE and deps['exact_hepta_tree']==TREE,'agent guide dependency core differs')
    report_raw=gzip.decompress(git(rt,'show',PACK+':'+PREFIX+'ACTUAL_EXAMPLE_VALIDATION.json.gz'));old=json.loads(report_raw);require(old['actual_pure_vm_calls']==320 and old['actual_expected_checked_traps']==23,'exact actual prior stock VM fixture domain differs')
    out.mkdir(mode=0o700);rows=[];native_calls=0;no_traps=0
    for filename in FILES:
        relative='examples/'+filename;raw=git(rt,'show',PACK+':'+PREFIX+relative);require(pin(raw)==deps['package_files'][relative],'source pack example hash differs');checked=assemble_program(raw);previous=next(r for r in old['examples'] if r['path']==relative);require(pin(checked.canonical_bytes)==previous['core'],'exact verified source core differs from prior')
        program=checked.as_dict();entry=previous['entry'];fn=next(f for f in program['functions'] if f['name']==entry);require(all(p['type'] in ('u8','u32','u64') for p in fn['params']) and len(fn['returns'])==1,'test must use pure scalar ABI');require(all(set(f['effects'])<= {'trap'} for f in program['functions']),'non-pure machine example forbidden')
        wanted=[];args=[];vm_rows=[];negative=0
        for t in previous['actual_rows']:
            expected=oracle(filename,t['arguments'])
            if expected is None:
                require(t.get('oracle_trap')=='overflow' and t['actual']['status']=='trapped','original stock trap evidence differs');negative+=1;continue
            require(t['oracle_result']==expected==t['actual']['result'],'independent oracle differs from original source observation');args.append(t['arguments']);wanted.append(expected);vm_rows.append({'arguments':t['arguments'],'source_VM_result':t['actual']['result'],'independent_oracle':expected})
        no_traps+=negative;folder=out/filename.removesuffix('.hepta');folder.mkdir();image=emit_program_machine(checked);mapped,mp=emit_assembly_machine_with_map(raw,source_name=relative);require(image==mapped and image.core_sha256==checked.sha256 and image.exports==(entry,),'actual direct source-map object differs or exports changed');text,inspection=inspect_object(image.object_bytes,62);require(text==image.text_bytes,'direct emitted machine bytes differ from independent ELF text')
        obj=folder/'program.x86_64.o';so=folder/'program.x86_64.so';obj_log=[];link_log=[]
        obj_receipt=compile_program_machine(image,program=checked,output=obj,kind='object',linker='/missing/explicit-no-linker',command_log=obj_log,timeout_seconds=20);require(obj.read_bytes()==image.object_bytes and not obj_log and obj_receipt['claims']['direct_machine_code'] and not obj_receipt['claims']['external_linker_used'],'stock direct object was not exact no-linker machine bytes')
        for feature in ('llvm_ir_used','llvm_codegen_used','assembler_used','rust_codegen_used','c_codegen_used','fallback_used'):require(obj_receipt['claims'][feature] is False,'unexpected backend participation '+feature)
        shared_receipt=compile_program_machine(image,program=checked,output=so,kind='shared',linker='ld',command_log=link_log,timeout_seconds=20);require(shared_receipt['claims']['external_linker_used'] and shared_receipt['claims']['direct_machine_code'] and not shared_receipt['claims']['assembler_used'] and not shared_receipt['claims']['llvm_codegen_used'] and shared_receipt['artifact_sha256']==pin(so.read_bytes())['sha256'],'stock shared link receipt differs')
        symbol,sym_info=inspect_shared_symbol(so.read_bytes(),entry);require(pin(symbol)['bytes']>0,'empty direct machine symbol')
        child_request=folder/'private_scalar_child.json';child_request.write_text(json.dumps({'shared':str(so.resolve()),'shared_pin':pin(so.read_bytes()),'entry':entry,'params':[p['type'] for p in fn['params']],'result_type':fn['returns'][0],'arguments':args,'symbol_pin':pin(symbol)},sort_keys=True))
        proc=subprocess.run([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--child',str(child_request)],capture_output=True,timeout=15);require(proc.returncode==0,'isolated positive scalar child failed '+filename+': '+proc.stderr.decode(errors='replace')[-350:]);result=json.loads(proc.stdout);require(result['actual_results']==wanted and result['actual_calls']==len(args) and result['loaded_symbol_exact'] and result['loaded_symbol_pre_post']==pin(symbol),'actual x64 machine code differs from independent oracle');native_calls+=len(args)
        for i,r in enumerate(vm_rows):r['actual_x86_64_machine_result']=result['actual_results'][i]
        row={'source_path':relative,'source':pin(raw),'verified_core':pin(checked.canonical_bytes),'entry':entry,'argument_types':[p['type'] for p in fn['params']],'result_type':fn['returns'][0],'actual_stock_VM_positive_cases':len(args),'actual_expected_VM_traps_not_executed_natively':negative,'actual_positive_machine_cases':vm_rows,'direct_x86_64_object':pin(obj.read_bytes()),'direct_x86_64_text':pin(image.text_bytes),'independent_object_inspection':inspection,'actual_source_map':{'schema':mp['schema'],'nodes':len(mp['nodes']),'source_sha256':mp['source_sha256'],'object_sha256':mp['object_sha256'] if 'object_sha256' in mp else image.sha256},'stock_object_receipt':obj_receipt,'stock_linked_shared_receipt':shared_receipt,'linked_shared':pin(so.read_bytes()),'independent_linked_symbol':sym_info,'isolated_machine_test':result,'actual_machine_execution_positive_finite_scope':True,'actual_native_trap_execution':False}
        # Linux direct AArch64 object only; never load/execute it, and do not
        # equate this separate direct backend to restricted mobile profiles.
        try:
            arm=emit_program_aarch64_direct(checked);arm_text,arm_inspect=inspect_object(arm.object_bytes,183);require(arm_text==arm.text_bytes and arm.core_sha256==checked.sha256 and arm.exports==(entry,),'actual AArch64 direct emitted object differs');arm_obj=folder/'program.aarch64-linux.o';arm_receipt=compile_program_aarch64_direct(arm,program=checked,output=arm_obj,kind='object',target=arm.target);require(arm_obj.read_bytes()==arm.object_bytes,'actual AArch64 object publication differs');row['direct_linux_aarch64_object']={'status':'SOURCE_EMITTED_OBJECT_ONLY_NOT_EXECUTED','object':pin(arm_obj.read_bytes()),'text':pin(arm.text_bytes),'inspection':arm_inspect,'stock_receipt':arm_receipt,'native_target_executed':False}
        except HIAProgramNativeRejected as refusal:row['direct_linux_aarch64_object']={'status':'ORIGINAL_BACKEND_REFUSED_NOT_EXECUTED','actual_refusal':str(refusal),'native_target_executed':False}
        rows.append(row);print('DIRECT_MACHINE_EXAMPLE',filename,len(args),'positive actual calls; AArch64',row['direct_linux_aarch64_object']['status'],flush=True)
    require(native_calls==297 and no_traps==23,'complete positive/source trap scope differs')
    report={'schema':'hepta.audit.agent-pack-stock-direct-machine-1549.v1','status':'ACTUAL_STOCK_X86_64_DIRECT_MACHINE_POSITIVE_ORACLE_PASS','exact_core':CORE,'exact_core_tree':TREE,'exact_runtime_pack':PACK,'exact_runtime_pack_tree':PTREE,'prior_actual_source_report':pin(report_raw),'actual_examples':len(rows),'actual_positive_x86_64_machine_calls':native_calls,'actual_original_VM_traps_preserved_not_executed_natively':no_traps,'actual_linux_aarch64_direct_objects_not_executed':sum(x['direct_linux_aarch64_object']['status']=='SOURCE_EMITTED_OBJECT_ONLY_NOT_EXECUTED' for x in rows),'actual_rows':rows,'external_linker_only_shared_linkage':True,'native_production_owner_executed':False,'native_macos_android_profile_expanded':False,'ordinary_service_or_install_qualified':False,'backend_refinement_universally_proved':False,'production_activated':False}
    (out/'ACTUAL_MACHINE_EXAMPLE_REPORT.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='actual_rows'},sort_keys=True),flush=True);_require_source_scope();require(not git(core,'status','--short') and not git(rt,'status','--short'),'source changed')
if __name__=='__main__':main()
