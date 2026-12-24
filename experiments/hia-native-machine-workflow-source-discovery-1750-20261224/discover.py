"""Detached exact-source machine workflow catalogue; no registered MCP or authority."""
from pathlib import Path
import hashlib,json,subprocess,sys
HEPTA='87b25b5fff3c53f53fcf95fdd427c6c39100dd1d';TREE='93e9de68241374666e00042a584099f232c14c10'
RUNTIME='2f19849a778c52dac79965df31a2a41c11750e21';RTTREE='ba1c6cbed08cc9e9023650574c56845fbd92bb81'
X='x86_64-unknown-linux-gnu';A='aarch64-unknown-linux-gnu';LOCAL='source_local_observed';GUEST='source_emulated_observed'
def git(root,*a):return subprocess.check_output(['git','-C',str(root),*a])
def exact(root,rev,path):
 raw=git(root,'show',rev+':'+path);assert (root/path).read_bytes()==raw,path
 return {'path':path,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def make(root,rt):
 root=Path(root);rt=Path(rt)
 for d,rev,tree in ((root,HEPTA,TREE),(rt,RUNTIME,RTTREE)):
  assert git(d,'rev-parse','HEAD').decode().strip()==rev and git(d,'rev-parse','HEAD^{tree}').decode().strip()==tree and not git(d,'status','--porcelain')
 definitions=[]
 def add(id,purpose,target,tokens,limits,files,notes):
  definitions.append((id,purpose,target,tokens,limits,files,notes))
 raw='hia_native_variable_identifier_v2_raw_source_20261224';desc='hia_native_raw_five_word_descriptor_20261224';machine='hia_native_raw_descriptor_to_x64_machine_20261224'
 add('named_v2_raw_two_function','front_end',X,['raw_ascii','v2_two_function_factor','native_name_events','native_symbol_binding','native_descriptor','actual_x64_machine','ordinary_validator_independent'],{'identifier_bytes':128,'source_bytes':4096,'export_count':1},[(raw,'variable.hepta'),(raw,'grammar.json'),(desc,'descriptor.hepta'),(machine,'target.py'),(machine,'output/generate.json'),(machine,'output/qualification.json'),(machine,'readback.json')],'Exact finite two-function factor skeleton; not a general v1/v2 parser. Actual 96 machine objects and 196608 ABI on same source family.')
 x='hia_x64_native_stream_register_dag_20261224';a='hia_arm64_authored_stream_register_dag_20261224';st='hia_x64_native_stream_pure_dag_20261224'
 add('x64_stream_register_32','machine_plan',X,['pure_u64','two_parameters','six_wrap_bit_ops','stream_descriptor','caller_registers','explicit_pressure_refusal'],{'operations':32,'export_count':1},[(x,'stream_register.hepta'),(x,'PUBLIC_SUMMARY.json'),(x,'ACTUAL.json.gz'),(x,'README.md')],'1114 accepted, eight explicit pressure refusals, 1111 direct SMT UNSAT plus three actual timeouts with independent structural equivalence; not standalone installed tool.')
 add('x64_stream_stack_32','machine_plan',X,['pure_u64','two_parameters','six_wrap_bit_ops','stream_descriptor','private_stack','explicit_alternative'],{'operations':32,'export_count':1},[(st,'stream_dag.hepta'),(st,'PUBLIC_SUMMARY.json'),(st,'ACTUAL.json.gz'),(st,'README.md')],'1114 graphs, two separate baseline/pruned variants. Explicit stack alternative, no silent fallback.')
 add('a64_stream_register_32','machine_plan',A,['pure_u64','two_parameters','six_wrap_bit_ops','stream_descriptor','caller_registers','explicit_pressure_refusal'],{'operations':32,'export_count':1},[(a,'stream_register_a64.hepta'),(a,'evidence/PUBLIC_SUMMARY.json'),(a,'evidence/ACTUAL.json.gz'),(a,'evidence/independent-readback.json')],'1122 exact direct UNSAT including eight prior x64 pressure graphs; actual QEMU, not physical A64.')
 x='hia_x64_native_named_multi_export_elf_20261224';local='hia_x64_native_local_reloc_elf_20261224';leaf='hia_arm64_native_leaf_container_relay_20261224';multi='hia_arm64_native_multiexport_elf_20261224'
 add('x64_named_elf','container',X,['elf64_relocatable','arbitrary_ordinary_ascii_names','global_exports','no_relocations'],{'identifier_bytes':128,'export_count':16},[(x,'named_container.hepta'),(x,'ACTUAL.json.gz'),(x,'PUBLIC_SUMMARY.json')],'75 actual byte-identical objects; all-global independent pure functions only.')
 add('x64_local_plt32','container',X,['elf64_relocatable','local_global_symbols','internal_plt32_e8','two_function_source'],{'export_count':1,'local_count':1,'relocation_count':2},[(local,'reloc_container.hepta'),(local,'ACTUAL.json.gz'),(local,'PUBLIC_SUMMARY.json')],'48 resolved original and 24 two-PLT32 actual objects; full linked text exact previous proved code. No undefined or arbitrary relocation.')
 add('a64_single_elf','container',A,['elf64_relocatable','global_exports','no_relocations','singleton'],{'export_count':1},[(leaf,'run_relay.py'),(leaf,'evidence/actual-summary.json'),(leaf,'evidence/independent-readback.json')],'29 actual native full objects exact stock, guest only.')
 add('a64_fixed_multi_elf','container',A,['elf64_relocatable','global_exports','no_relocations','fixed_decimal_names'],{'export_count':16},[(multi,'arm64_multiexport.hepta'),(multi,'evidence/actual-summary.json'),(multi,'evidence/independent-readback.json')],'57 actual native fixed same-width dag_ objects, guest only. No arbitrary ASCII naming claim.')
 f32='hia-true-width-binary32-divsqrt-1718-20261224';f64='hia-detached-typed-binary64-1633-20261224';cmp='hia-pure-numeric-comparison-1549-20261224'
 for target in (X,A):
  suffix='actual/PUBLIC_REPORT.json.gz' if target==X else 'actual-a64/PUBLIC_REPORT.json.gz'
  add('detached_f32_'+('x64' if target==X else 'a64'),'numeric',target,['detached_typed_numeric','f32','vec2f32','raw_private_abi','nonfused_arithmetic','rne','canonical_nan'],{'operations':5},[(f32,'binary32_full.hepta'),(f32,'numeric.py'),(f32,'README.md'),(f32,suffix)],'Explicit add/sub/mul/div/sqrt single rounding. Not ordinary HIA f32/SIMD/FP ABI; full direct div/sqrt SMT timeout retained.')
  add('detached_f64_'+('x64' if target==X else 'a64'),'numeric',target,['detached_typed_numeric','f64','vec2f64','raw_private_abi','nonfused_arithmetic','rne','canonical_nan'],{'operations':5,'source_bytes':4096},[(f64,'numeric.py'),(f64,'README.md'),(f64,suffix)],'One to five explicitly rounded operations, raw GPR words and two independent exports for vec2f64. No ordinary FP ABI.')
  add('detached_compare_'+('x64' if target==X else 'a64'),'numeric',target,['detached_typed_numeric','f32','f64','ordered_predicates','unordered','raw_total_cmp','raw_private_abi'],{},[(cmp,'binary_numeric_compare.hepta'),(cmp,'numeric.py'),(cmp,'proof.py'),(cmp,suffix)],'Ordered signed-zero and NaN behavior separate from raw bit total order. No ordinary type semantics.')
 macro='hia_native_macro_exact_semantic_work_20261224'
 add('semantic_work_portfolio','macro',X,['exact_known_query_trace','stock_vm_tick_metric','native_global_choice','explicit_budget_refusal'],{'tasks_per_group':8},[(macro,'WORK.json'),(macro,'BUDGET.json'),(macro,'TRACE.json.gz'),(macro,'plan_and_replay.py')],'Exact finite immutable query sequences only; not native CPU/time or universal NDU.')
 profiles=[]
 for id,purpose,target,tokens,limits,records,notes in definitions:
  profiles.append({'profile':id,'purpose':purpose,'target':target,'scope':LOCAL if target==X else GUEST,'capabilities':tokens,'limits':limits,'artifacts':[exact(root,HEPTA,'experiments/'+folder+'/'+f) for folder,f in records],'notes':notes,'ordinary_default':False,'installed':False,'physical':False})
 return {'schema':'hepta.runtime.audit.detached-native-workflow-catalogue.v2','hepta_commit':HEPTA,'hepta_tree':TREE,'runtime_commit':RUNTIME,'runtime_tree':RTTREE,'old_runtime_catalog':exact(rt,RUNTIME,'src/mcp/hia_tool_catalog.json'),'profiles':profiles,'registered_or_installed':False,'production':False}
def query(m,purpose,target,scope,requires=None,limits=None):
 requires=[] if requires is None else requires;limits={} if limits is None else limits
 if type(purpose) is not str or type(target) is not str or type(scope) is not str or type(requires) is not list or any(type(x) is not str for x in requires) or len(requires)!=len(set(requires)) or type(limits) is not dict or any(type(v) is not int or v<=0 for v in limits.values()):return None
 if target not in (X,A) or scope!=(LOCAL if target==X else GUEST):return None
 if purpose not in {p['purpose'] for p in m['profiles']}:return None
 known={t for p in m['profiles'] for t in p['capabilities']};known_limits={l for p in m['profiles'] for l in p['limits']}
 if not set(requires)<=known or not set(limits)<=known_limits:return None
 matches=[p for p in m['profiles'] if p['purpose']==purpose and p['target']==target and set(requires)<=set(p['capabilities']) and all(k in p['limits'] and v<=p['limits'][k] for k,v in limits.items())]
 return {'status':'FINITE_SOURCE_CANDIDATES_ONLY','profiles':matches,'default_selection':None,'not_execution_authority':True,'registered_or_installed':False}
if __name__=='__main__':Path(sys.argv[3]).write_text(json.dumps(make(sys.argv[1],sys.argv[2]),indent=2,sort_keys=True)+'\n')
