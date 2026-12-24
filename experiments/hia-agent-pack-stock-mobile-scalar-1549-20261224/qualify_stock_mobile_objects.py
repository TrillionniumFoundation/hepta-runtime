#!/usr/bin/env python3
"""Exact cold-start pack against pre-existing hosted scalar object profiles only."""
import argparse,gzip,hashlib,json,os,struct,subprocess,sys,zipfile
from pathlib import Path
CORE='50fa70272c8f5528172b644b21d3d5630890e451';TREE='7525e5bbc2edd81efe5c127950244954aa06df04';RT='4544be62643af7116c2a59a588f685dd0dfafa7e';PACK='46102e083e219838f34335c911e8729bd9bd7b47';PTREE='a7192d32350a0988233459da921ac4139082c2bd';BASE='241eef0cb6dfacebd1505a1bdfa7f73cf54414bc';BTREE='5d98170cdeaabd8d064b7a2e2194252c49bd0e6b';PREFIX='experiments/hia-agent-only-cold-discovery-pack-1549-20261224/'
FILES=('01_add_u32_v8.hepta','02_affine_u64_v8.hepta','03_branch_distance_v9.hepta','04_call_helper_v9.hepta','05_checked_u8_v9.hepta')
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def require(ok,why):
    if not ok:raise ValueError(why)
def git(r,*args):return subprocess.check_output(['git','-C',str(r),*args])
def dump(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def extent(raw,start,n,why):
    require(0<=start<=len(raw) and 0<=n<=len(raw)-start,why);return raw[start:start+n]
def fixed_name(raw):return raw.split(b'\0',1)[0].decode('ascii')
def string(raw,off):
    require(0<=off<len(raw),'invalid string boundary');end=raw.find(b'\0',off);require(end>=off,'unterminated string');return raw[off:end].decode('ascii')

def inspect_macho(raw,name):
    # Independent Mach-O64 parser. Does not use Hepta's writer/inspection code.
    require(len(raw)>=32,'truncated Mach-O header');magic,cpu,subtype,typ,ncmd,cmdbytes,flags,reserved=struct.unpack_from('<8I',raw)
    require((magic,cpu,subtype,typ,ncmd,flags,reserved)==(0xfeedfacf,0x0100000c,0,1,4,0,0),'wrong Apple arm64 object header')
    section=None;symbol=None;version=None;dynamic=None;seen=set();at=32;limit=32+cmdbytes;require(limit<=len(raw),'invalid command extent')
    for _ in range(ncmd):
        require(at+8<=limit,'truncated command');cmd,size=struct.unpack_from('<II',raw,at);require(size>=8 and size%8==0 and at+size<=limit and cmd not in seen,'invalid/duplicate load command');seen.add(cmd)
        if cmd==0x19:
            require(size==152,'unexpected segment extent');_,_,seg,vmaddr,vmsize,fo,fs,maxprot,initprot,ns,fl=struct.unpack_from('<II16sQQQQiiII',raw,at);require(ns==1 and vmaddr==0 and fl==0,'not a single object section');sec=struct.unpack_from('<16s16sQQIIIIIIII',raw,at+72);sname,sseg,addr,slen,off,align,reloff,relcount,sflags,r1,r2,r3=sec
            require((fixed_name(sname),fixed_name(sseg),addr,slen,off,align,relcount,sflags,r1,r2,r3)==('__text','__TEXT',0,vmsize,fo,4,0,0x80000400,0,0,0) and fs==slen and slen>0 and slen%4==0 and off%16==0 and off>=limit and reloff>=off+slen,'invalid code section/relocation extent')
            extent(raw,reloff,0,'invalid empty relocations');section=(off,slen,sflags,maxprot,initprot)
        elif cmd==0x32:
            require(size==24,'invalid build version extent');_,_,platform,minos,sdk,tools=struct.unpack_from('<6I',raw,at);require((platform,minos,sdk,tools)==(1,13<<16,0,0),'unexpected macOS minimum version');version=(platform,minos)
        elif cmd==2:
            require(size==24,'invalid symbol command extent');_,_,off,count,stroff,strsize=struct.unpack_from('<6I',raw,at);require(count==1 and stroff>=off+16 and stroff+strsize==len(raw),'expected unique complete symbol and strings');symbol=(off,stroff,strsize)
        elif cmd==0x0b:
            require(size==80,'invalid dynamic symbol command extent');dynamic=struct.unpack_from('<20I',raw,at);require(dynamic[2:8]==(0,0,0,1,1,0) and not any(dynamic[8:]),'unexpected local/undefined symbols or metadata')
        else:raise ValueError('unexpected load command')
        at+=size
    require(at==limit and seen=={0x19,0x32,2,0x0b} and section and symbol and version and dynamic,'incomplete load commands');off,n,secflags,maxprot,initprot=section;so,st,sts=symbol;require(so>=off+n,'symbol and code overlap');sdata=extent(raw,so,16,'truncated symbol');strtab=extent(raw,st,sts,'truncated strings');idx,typ,sect,desc,value=struct.unpack('<IBBHQ',sdata);require((typ,sect,desc,value)==(0x0f,1,0,0) and string(strtab,idx)=='_'+name,'unique defined public Darwin symbol mismatch');text=extent(raw,off,n,'text outside file');return text,{'format':'MACHO64','file_type':'MH_OBJECT','cpu_type':cpu,'platform':'macos','minimum_os':'13.0','text':pin(text),'section':'__TEXT,__text','section_flags':secflags,'segment_maxprot':maxprot,'segment_initprot':initprot,'export':'_'+name,'relocations':0,'undefined_symbols':0,'instruction_words':len(text)//4}

def inspect_elf(raw,name):
    # Independent ELF64 parser; verify CPU, exact defined symbol and no reloc/import.
    require(len(raw)>=64 and raw[:7]==b'\x7fELF\x02\x01\x01','not ELF64 little-endian');fields=struct.unpack_from('<16sHHIQQQIHHHHHH',raw);ident,typ,mach,version,entry,ph,sh,fl,eh,pe,pn,se,sn,si=fields
    require((typ,mach,version,entry,ph,fl,eh,pe,pn,se,sn)==(1,183,1,0,0,0,64,0,0,64,7) and 0<si<sn and sh%8==0 and sh+sn*se==len(raw),'invalid AArch64 object header/table extent');rows=[struct.unpack_from('<IIQQQQIIQQ',raw,sh+i*se) for i in range(sn)]
    def data(i):
        v=rows[i];require(v[4]+v[5]<=sh,'section data extends to section table');return extent(raw,v[4],v[5],'section outside object')
    names=[string(data(si),v[0]) for v in rows];require(set(names)=={'','.text','.rela.text','.symtab','.strtab','.shstrtab','.note.GNU-stack'} and len(set(names))==sn,'unexpected/duplicate sections');tid=names.index('.text');t=rows[tid];text=data(tid);require(t[1]==1 and t[2]==6 and t[3]==0 and len(text)>0 and len(text)%4==0 and t[4]%16==0 and t[8]==16,'invalid nonwritable executable text');require(all(r[5]==0 for r in rows if r[1] in (4,9)) and rows[names.index('.note.GNU-stack')][2]==0,'unexpected relocations or executable-stack note');sid=names.index('.symtab');s=rows[sid];require(s[1]==2 and s[6]==names.index('.strtab') and s[7]==3 and s[9]==24 and s[5]==96,'unexpected symbol table inventory');symdata=data(sid);strings=data(s[6]);symbols=[]
    for at in range(0,len(symdata),24):
        n,info,other,section,value,size=struct.unpack_from('<IBBHQQ',symdata,at);symbols.append((string(strings,n),info,other,section,value,size))
    require(symbols==[('',0,0,0,0,0),('',3,0,tid,0,0),('$x',0,0,tid,0,0),(name,0x12,0,tid,0,len(text))],'exact ELF public definition/code mapping or import inventory differs');return text,{'format':'ELF64','file_type':'ET_REL','machine':mach,'text':pin(text),'section':'.text','section_flags':t[2],'export':name,'relocations':0,'undefined_symbols':0,'instruction_words':len(text)//4,'nonexecuting_stack_note':True}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--hepta',required=True,type=Path);parser.add_argument('--runtime',required=True,type=Path);parser.add_argument('--output',required=True,type=Path);a=parser.parse_args();core,rt,out=a.hepta.resolve(strict=True),a.runtime.resolve(strict=True),a.output.absolute();require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(core) and not out.is_relative_to(rt),'fresh private output required');require(git(core,'rev-parse','HEAD').decode().strip()==CORE and git(core,'rev-parse','HEAD^{tree}').decode().strip()==TREE,'exact Core required');require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(rt,'rev-parse',PACK+'^{tree}').decode().strip()==PTREE and git(rt,'rev-parse',BASE+'^{tree}').decode().strip()==BTREE,'exact Runtime pack/base required');require(not git(core,'status','--short') and not git(rt,'status','--short'),'source must be clean')
    sys.path.insert(0,str(core));from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_core_api import build_core
    from hepta.hia_arm64_scalar import emit_macos_arm64_scalar_object,MacOSArm64ScalarRejected
    from hepta.hia_android_arm64_scalar import emit_android_arm64_scalar_object,AndroidArm64ScalarRejected
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope();pack=lambda name:git(rt,'show',PACK+':'+PREFIX+name);deps=json.loads(pack('DEPENDENCIES.json'));caps=json.loads(pack('CAPABILITIES.json'));prior_raw=gzip.decompress(pack('ACTUAL_EXAMPLE_VALIDATION.json.gz'));prior=json.loads(prior_raw);require(deps['exact_hepta_commit']==CORE and deps['exact_hepta_tree']==TREE,'pack source identity differs');require(pin(pack('CAPABILITIES.json'))==deps['package_files']['CAPABILITIES.json'],'pack discovery identity differs');profiles=(('macos-arm64-scalar-object-hosted','arm64-apple-macos13',emit_macos_arm64_scalar_object,MacOSArm64ScalarRejected,inspect_macho,'macos'),('android-arm64-scalar-object-hosted','aarch64-linux-android',emit_android_arm64_scalar_object,AndroidArm64ScalarRejected,inspect_elf,'android'));out.mkdir(mode=0o700);rows=[];members={};positives=negatives=occupied=structural_negative=0
    for filename in FILES:
        rel='examples/'+filename;raw=pack(rel);require(pin(raw)==deps['package_files'][rel],'pack example bytes differ');checked=assemble_program(raw);old=next(r for r in prior['examples'] if r['path']==rel);require(pin(checked.canonical_bytes)==old['core'],'exact pack verified Core differs');entry=old['entry'];arts=[];texts=[]
        for backend,target,emit,Refused,inspect,kind in profiles:
            profile=caps['build_profiles'][backend];require(profile['target']==target and profile['core_schemas']==['hepta.hia.program.v8'] and profile['effects']==[] and profile['functions']==profile['blocks']==profile['results']==1 and profile['kinds']==['object'],'exact discovered finite profile differs');destination=out/(filename.removesuffix('.hepta')+'.'+kind+'.o');args={'backend':backend,'target':target,'kind':'object'}
            if filename in FILES[:2]:
                image=emit(checked,target=target);receipt=build_core(checked,destination,**args);actual=destination.read_bytes();require(actual==image.object_bytes and receipt['artifact_sha256']==image.sha256 and receipt['artifact_bytes']==len(actual) and receipt['text_sha256']==pin(image.text_bytes)['sha256'] and receipt['core_sha256']==checked.sha256 and image.exports==(entry,) and receipt['exports']==[entry],'actual emitted/published object differs');require(all(receipt[key] is False for key in ('llvm_ir_used','external_assembler_used','external_linker_used','fallback_used','self_hosted','mcp_producer_available','backend_refinement_proved','native_execution_established','whole_native_delivery_qualified')),'unexpected profile claim');text,info=inspect(actual,entry);require(text==image.text_bytes,'independent object text differs from emitter');texts.append(text);members[destination.name]=actual;positives+=1
                try:build_core(checked,destination,**args)
                except Refused as e:require(destination.read_bytes()==actual and 'new path' in str(e),'existing output refusal changed artifact');occupied+=1;occupied_refusal=str(e)
                else:raise ValueError('existing output accepted')
                bad=[]
                for label,variant,ename in [('truncated',actual[:20],entry),('wrong_magic',b'BAD!'+actual[4:],entry),('wrong_symbol_name',actual,entry+'_wrong')]:
                    try:inspect(variant,ename)
                    except ValueError as e:bad.append({'case':label,'actual_independent_parser_refusal':str(e)});structural_negative+=1
                    else:raise ValueError('independent structure false-positive '+label)
                receipt=dict(receipt);receipt.pop('output');arts.append({'backend':backend,'target':target,'status':'STOCK_HOSTED_DIRECT_OBJECT_EMITTED_NOT_EXECUTED','discovered_profile':profile,'object':pin(actual),'independent_structure':info,'stock_receipt_without_private_output':receipt,'actual_existing_output_refusal':occupied_refusal,'independent_parser_negative_controls':bad})
            else:
                try:build_core(checked,destination,**args)
                except Refused as e:require(not destination.exists() and not destination.is_symlink() and 'exact primitive v8 and one function are required' in str(e),'wrong original unsupported schema refusal');arts.append({'backend':backend,'target':target,'status':'ORIGINAL_PROFILE_REFUSED_NO_OUTPUT','actual_refusal':str(e),'no_output':True,'discovered_profile':profile});negatives+=1
                else:raise ValueError('stock narrow profile unexpectedly broadened')
        if texts:require(len(texts)==2 and texts[0]==texts[1],'actual same eligible scalar lowering differs between target object wrappers')
        rows.append({'source_path':rel,'source':pin(raw),'verified_core':pin(checked.canonical_bytes),'entry':entry,'actual_same_eligible_machine_text_both_formats':bool(texts),'actual_profiles':arts});print('STOCK_MOBILE_OBJECT_EXAMPLE',filename,[r['status'] for r in arts],flush=True)
    require((positives,negatives,occupied,structural_negative,len(members))==(4,6,4,12,4),'finite domain counts differ');manifest={name:pin(data) for name,data in sorted(members.items())};archive=out/'OBJECT_ARTIFACTS.zip'
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,data in sorted(members.items()):
            zi=zipfile.ZipInfo(name,(2026,12,24,0,0,0));zi.external_attr=0o100644<<16;zi.compress_type=zipfile.ZIP_DEFLATED;z.writestr(zi,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with zipfile.ZipFile(archive) as z:require(z.namelist()==sorted(members) and all(z.read(k)==v for k,v in members.items()),'artifact archive bytes differ')
    report={'schema':'hepta.audit.agent-pack-stock-mobile-scalar-objects-1549.v1','status':'ACTUAL_STOCK_HOSTED_SCALAR_OBJECT_PROFILE_CONTROLS_PASS','exact_hepta_commit':CORE,'exact_hepta_tree':TREE,'exact_agent_pack_commit':PACK,'exact_agent_pack_tree':PTREE,'prior_direct_example_commit':BASE,'prior_direct_example_tree':BTREE,'prior_actual_source_report':pin(prior_raw),'actual_stock_object_builds':positives,'actual_stock_unsupported_profile_refusals_no_output':negatives,'actual_stock_existing_output_refusals_unchanged':occupied,'actual_independent_structure_negative_controls':structural_negative,'actual_artifact_archive':pin(archive.read_bytes()),'artifact_members':manifest,'actual_rows':rows,'physical_target_execution':False,'hosted_profile_expanded':False,'native_helper_selected':False,'production_or_installation_qualified':False,'formal_backend_refinement_proved':False}
    (out/'ACTUAL_MOBILE_OBJECT_REPORT.json').write_bytes(dump(report));_require_source_scope();require(not git(core,'status','--short') and not git(rt,'status','--short'),'source mutated');print(json.dumps({k:v for k,v in report.items() if k!='actual_rows'},sort_keys=True),flush=True)
if __name__=='__main__': main()
