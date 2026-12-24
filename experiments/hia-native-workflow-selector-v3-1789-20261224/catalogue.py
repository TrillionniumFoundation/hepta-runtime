"""Repin proven source receipts, not ordinary or deployed tool capabilities."""
from pathlib import Path
import json,subprocess,hashlib,sys
H='b32c08cc08737cd08c335fca7434e0ebbd6ee7ed'
T='322c778e993af166bbd26f8fdf89546fb0573b8a'
R='a13b7a5fc3d7999b9345c15cc53a3b9d12acacb0'
RT='3e0cb8d6661a33e6213ccf4870867f67a693514f'
X='x86_64-unknown-linux-gnu';A='aarch64-unknown-linux-gnu';W='x86_64-pc-windows-msvc'
L='source_local_observed';G='source_emulated_observed';M='source_linux_ms_abi_observed'
git=lambda r,*a:subprocess.check_output(['git','-C',str(r),*a])
sha=lambda b:hashlib.sha256(b).hexdigest()
def exact(r,rev,path):
 raw=git(r,'show',rev+':'+path);assert (r/path).read_bytes()==raw,path
 return {'path':path,'bytes':len(raw),'sha256':sha(raw)}
def make(root,rt,previous):
 for d,rev,tree in ((root,H,T),(rt,R,RT)):
  assert git(d,'rev-parse','HEAD').decode().strip()==rev and git(d,'rev-parse','HEAD^{tree}').decode().strip()==tree and not git(d,'status','--porcelain')
 old=json.loads(previous.read_bytes());profiles=old['profiles']
 for p in profiles:
  for a in p['artifacts']:assert exact(root,H,a['path'])==a
 def add(id,purpose,target,scope,cap,limits,folder,files,note):
  profiles.append({'profile':id,'purpose':purpose,'target':target,'scope':scope,'capabilities':cap.split(),'limits':limits,'artifacts':[exact(root,H,'experiments/'+folder+'/'+f) for f in files],'notes':note,'ordinary_default':False,'installed':False,'physical':False})
 add('x64_undefined_pure_elf_link','container',X,L,'elf64_relocatable external_pure_symbol_link exact_resolved_call_bytes two_objects local_global_symbols',{'export_count':1,'relocation_count':2},'hia_x64_native_undefined_pure_link_elf_20261224',['undefined_container.hepta','PUBLIC_SUMMARY.json','ACTUAL.json.gz'],'24 bounded pure pair links; no external services or general link.')
 add('a64_internal_call26','container',A,G,'elf64_relocatable local_global_symbols internal_call26 two_function_source',{'export_count':1,'local_count':1},'hia_arm64_native_internal_reloc_elf_20261224',['arm64_internal_reloc.hepta','evidence/actual-summary.json','evidence/independent-readback.json'],'8 actual objects, 588 guest calls; bounded pure calls only.')
 add('a64_resolved_call26','container',A,G,'elf64_relocatable call26_resolution actual_relocation_replay exact_resolved_call_bytes',{'relocation_count':8},'hia_arm64_native_reloc_resolve_20261224',['arm64_reloc_resolve.hepta','evidence/actual-summary.json','evidence/independent-readback.json'],'4 closed objects, 14 resolutions, 648 guest ABI; not general linker.')
 add('win64_stream_register','machine_plan',W,M,'pure_u64 six_wrap_bit_ops stream_descriptor caller_registers explicit_pressure_refusal ms_x64_abi coff_relocatable',{'operations':32},'hia_win64_native_stream_register_dag_20261224',['win64_stream_register.hepta','PUBLIC_SUMMARY.json','ACTUAL.json.gz'],'1114 positive actual; 3 direct SMT timeout retained. Linux Microsoft ABI only.')
 add('win64_stream_stack','machine_plan',W,M,'pure_u64 six_wrap_bit_ops stream_descriptor private_stack explicit_alternative ms_x64_abi coff_relocatable',{'operations':32},'hia_win64_native_stream_stack_dag_20261224',['win64_stream_stack.hepta','PUBLIC_SUMMARY.json','ACTUAL.json.gz'],'1122 native graphs including pressure cases, all-input checks and Linux MS ABI only.')
 add('win64_single_native_coff','container',W,M,'coff_relocatable singleton global_exports no_relocations ms_x64_abi native_coff_bytes',{'export_count':1},'hia_win64_native_coff_leaf_container_20261224',['PUBLIC_SUMMARY.json','ACTUAL.json.gz'],'48 actual stock-equal leaf COFF objects, not Windows loader.')
 add('win64_multi_native_coff','container',W,M,'coff_relocatable global_exports no_relocations native_coff_bytes multiple_exports ms_x64_abi',{},'hia_win64_native_coff_multi_export_20261224',['coff_multi.hepta','PUBLIC_SUMMARY.json','ACTUAL.json.gz'],'15 native true-leaf objects, 93 exports; no unmeasured export ceiling.')
 add('win64_frame_native_coff','container',W,M,'coff_relocatable native_coff_bytes ms_x64_abi static_pe_link pdata_xdata addr32nb frame_only_unwind',{},'hia_win64_native_coff_frame_unwind_20261224',['frame_coff.hepta','PUBLIC_SUMMARY.json','ACTUAL.json.gz'],'30 actual framed objects; 15 static PE files; no Windows OS unwind.')
 add('raw_stream_x64','front_end',X,L,'raw_ascii native_name_events native_descriptor stream_descriptor ordinary_validator_independent native_symbol_binding raw_v1_v2 full_ascii_name_128 actual_x64_machine',{'operations':32,'identifier_bytes':128},'hia_native_stream_raw_to_x64_20261224',['README.md','compact/manifest.json','compact/report.json.gz','readback.json'],'Corrected chain #1775/#1777, 240 native objects; no general assembler.')
 for target,scope in [(X,L),(W,M)]:
  add('raw_crossabi_'+('x64' if target==X else 'ms'),'front_end',target,scope,'raw_ascii native_descriptor stream_descriptor native_name_events raw_v1_v2 pure_u64 actual_crossabi_native_source native_object_bytes explicit_pressure_refusal'+(' ms_x64_abi static_pe_link' if target==W else ' actual_x64_machine'),{'operations':32,'identifier_bytes':128},'hia_native_raw_crossabi_source_object_20261224',['PUBLIC_SUMMARY.json','ACTUAL.json.gz','README.md'],'41 raw source fixtures, 158 native objects and 9006 combined actual Linux ABI. Windows portion not Windows OS.')
 for target,scope,suffix in [(X,L,'actual/PUBLIC_REPORT.json.gz'),(A,G,'actual-a64/PUBLIC_REPORT.json.gz')]:
  add('fp_width_'+('x64' if target==X else 'a64'),'numeric',target,scope,'detached_typed_numeric f32 f64 float_width_conversion rne canonical_nan raw_private_abi',{},'hia-exact-fp-width-conversion-1549-20261224',['numeric_width_conversion.hepta','README.md',suffix],'Exact binary32↔binary64 finite raw ABI; no ordinary typing.')
 # Actual mixed FP register ABI evidence is a single combined report.
 for target,scope,tok in [(X,L,'sysv_xmm'),(A,G,'aapcs_v_scalar')]:
  add('typed_scalar_abi_'+('x64' if target==X else 'a64'),'numeric',target,scope,'detached_typed_numeric f32 f64 scalar_fp_abi '+tok+' fma explicit_fp_state',{},'hia-typed-scalar-abi-1549-20261224',['abi_packet.hepta','README.md','actual/PUBLIC_REPORT.json.gz'],'12 actual typed arithmetic/FMA wrappers, 19128 combined full ABI diagnostics; finite current guest only on A64.')
 for target,scope,suffix in [(X,L,'actual/PUBLIC_REPORT.json.gz'),(A,G,'actual-a64/PUBLIC_REPORT.json.gz')]:
  add('fp32_integer_q32_'+('x64' if target==X else 'a64'),'numeric',target,scope,'detached_typed_numeric f32 integer_q32 direct_single_round conversion_status raw_private_abi rne',{},'hia-fp32-integer-q32-status-1549-20261224',['binary32_integer_q32.hepta','README.md',suffix],'Direct FP32 integer and Q32, status separate raw results, no F64 intermediate or ordinary admission.')
  add('unified_numeric_'+('x64' if target==X else 'a64'),'numeric',target,scope,'detached_typed_numeric f32 f64 mixed_numeric_ssa separately_typed_operations raw_private_abi',{},'hia-detached-unified-numeric-1549-20261224',['unified.py','semantic.py','README.md',suffix],'34 actual bounded mixed SSA fixtures, separate raw private ABI; no generic ordinary support.')
 assert len({p['profile'] for p in profiles})==len(profiles)<64
 return {'schema':'hepta.runtime.audit.detached-native-workflow-catalogue.v3','hepta_commit':H,'hepta_tree':T,'runtime_commit':R,'runtime_tree':RT,'old_runtime_catalog':exact(rt,R,'src/mcp/hia_tool_catalog.json'),'previous_manifest_sha256':sha(previous.read_bytes()),'profiles':profiles,'registered_or_installed':False,'production':False}
def query(m,purpose,target,scope,requires=None,limits=None):
 req=[] if requires is None else requires;lim={} if limits is None else limits;profiles=m['profiles']
 if type(purpose) is not str or type(target) is not str or type(scope) is not str or type(req) is not list or any(type(x) is not str for x in req) or len(req)!=len(set(req)) or type(lim) is not dict or any(type(v) is not int or v<=0 for v in lim.values()):return None
 if (target,scope) not in {(p['target'],p['scope']) for p in profiles} or purpose not in {p['purpose'] for p in profiles}:return None
 if not set(req)<={x for p in profiles for x in p['capabilities']} or not set(lim)<={k for p in profiles for k in p['limits']}:return None
 matches=[p for p in profiles if (p['target'],p['scope'],p['purpose'])==(target,scope,purpose) and set(req)<=set(p['capabilities']) and all(k in p['limits'] and v<=p['limits'][k] for k,v in lim.items())]
 return {'status':'FINITE_SOURCE_CANDIDATES_ONLY','profiles':matches,'default_selection':None,'not_execution_authority':True,'registered_or_installed':False}
if __name__=='__main__':
 root,rt,prev,out=map(Path,sys.argv[1:5]);d=make(root,rt,prev);out.write_text(json.dumps(d,sort_keys=True,indent=2)+'\n');print(len(d['profiles']),len({t for p in d['profiles'] for t in p['capabilities']}),sum(len(p['artifacts']) for p in d['profiles']))
