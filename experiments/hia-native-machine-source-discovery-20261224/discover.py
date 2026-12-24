"""Exact read-only finite native source/target profile catalogue, no installation."""
from pathlib import Path
import hashlib,json,subprocess,sys
COMMIT='5eeb378bf008d70921eef9cae3702146a9a755a6';TREE='ac8903994ea8e0fb5646b56dea26416c9cecf88b';X64='x86_64-unknown-linux-gnu';A64='aarch64-unknown-linux-gnu'
def exact(root,folder,name):
 path='experiments/'+folder+'/'+name
 raw=subprocess.check_output(['git','-C',str(root),'show',COMMIT+':'+path]);assert (root/path).read_bytes()==raw,path
 return {'path':path,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
def make(root):
 root=Path(root);assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD']).decode().strip()==COMMIT;assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD^{tree}']).decode().strip()==TREE
 definitions=[
 ('x64_pure_dag','pure_dag',X64,'hia_x64_native_pure_dag_algebra_20261224','dag_algebra_planner.hepta',['PUBLIC_SUMMARY.json','ACTUAL.json.gz','BENCHMARK.json'],{'ordinary_source':'v8 scalar u64 two params, 1–4 prior SSA wrap/bit operations','source_only':True,'no_memory_calls':True,'planner_and_target_observed':'x64 local','verified_programs':372}),
 ('a64_pure_dag','pure_dag',A64,'hia_a64_native_pure_dag_algebra_20261224','dag_a64_algebra_planner.hepta',['PUBLIC_SUMMARY.json','GENERATION.json.gz','A64_ACTUAL.json'],{'ordinary_source':'same v8 scalar u64 descriptor and 372 source graphs','source_only':True,'no_memory_calls':True,'planner_and_target_observed':'A64 emulated'}),
 ('x64_literal_dag','literal_dag',X64,'hia_x64_native_pure_dag_compact_constant_20261224','dag_compact_constant_planner.hepta',['PUBLIC_SUMMARY.json','ACTUAL.json.gz','BENCHMARK.json'],{'ordinary_source':'explicit same scalar DAG with full u64 literal flags and bounded immediate encodings','verified_programs':394,'no_memory_calls':True}),
 ('a64_literal_dag','literal_dag',A64,'hia_a64_native_pure_dag_compact_constant_20261224','dag_a64_compact_constant_planner.hepta',['PUBLIC_SUMMARY.json','GENERATION.json.gz','A64_ACTUAL.json'],{'ordinary_source':'same 394 typed scalar literal graphs','planner_and_target_observed':'A64 emulated'}),
 ('native_v2_parser','canonical_source',X64,'hia_authored_x64_native_v2_convenience_20261224','token_text.hepta',['internal.hepta','internal-v2.hepta','grammar.json','README.md','output/generate.json'],{'ordinary_source':'exact bounded two-function v2 typed const/call/block entry(*) grammar, original ordinary validator required','not_general_parser':True}),
 ('native_v1_renderer','canonical_source',X64,'hia_authored_x64_native_v1_canonical_renderer_20261224','token_text.hepta',['internal.hepta','internal-v2.hepta','grammar.json','README.md','output/generate.json'],{'ordinary_source':'exact bounded v2 skeleton → v1 source bytes; ordinary migration/map parity and admission independently mandatory','complete_canonical_texts':154,'not_general_parser':True}),
 ('neon_mul4u16','raw_simd',A64,'hia_arm64_authored_neon4u16_20261224','hia_neon_mul4u16.hepta',['arm64_neon4u16.hepta','evidence/actual-generation.json','evidence/actual-execution.json','evidence/independent-readback.json'],{'ordinary_source':'raw u64 two input four packed u16 lanes wrapping MUL, no ordinary vector type','target_observed':'A64 emulated','private_FP_env_preserved':True}),
 ('neon_uqadd4u16','raw_simd',A64,'hia_arm64_authored_neon4u16_20261224','hia_neon_uqadd4u16.hepta',['arm64_neon4u16.hepta','evidence/actual-generation.json','evidence/actual-execution.json','evidence/independent-readback.json'],{'ordinary_source':'raw u64 packed unsigned saturating lane add, no ordinary vector type','target_observed':'A64 emulated','FPSR_QC_restored':True}),
 ('pure_fma_x64','raw_fma',X64,'hia-binary64-fma-pure-bits-1549-20261224','binary64_fma.hepta',['PUBLIC_REPORT.json.gz','ACTUAL_SOURCE_PROOFS.json.gz','README.md'],{'ordinary_source':'three raw u64 binary64 bits, true fused one-round finite and explicit IEEE special semantics','not_ordinary_typed_f64':True,'exact_independent_triples':197526}),
 ('pure_fma_a64','raw_fma',A64,'hia-binary64-fma-pure-bits-1549-20261224','binary64_fma.hepta',['PUBLIC_REPORT.json.gz','ACTUAL_SOURCE_PROOFS.json.gz','README.md'],{'ordinary_source':'same raw binary64 FMA semantics','exact_independent_triples':197526,'target_observed':'A64 emulated','not_ordinary_typed_f64':True}),
 ('mixed_tuple_x64','raw_mixed_tuple',X64,'hia-binary64-mixed-numeric-tuple-1549-20261224','packet_emit.hepta',['PUBLIC_REPORT.json.gz','ACTUAL_BENCHMARK.json.gz','README.md'],{'ordinary_source':'explicit private five-register numeric tuple diagnostic, not ordinary HIA ABI','exact_tuple_rows':136453,'only_private_ABI':True}),
 ('mixed_tuple_a64','raw_mixed_tuple',A64,'hia-binary64-mixed-numeric-tuple-1549-20261224','packet_emit.hepta',['PUBLIC_REPORT.json.gz','ACTUAL_BENCHMARK.json.gz','README.md'],{'ordinary_source':'same explicit private five-register numeric tuple','exact_tuple_rows':136453,'target_observed':'A64 emulated','only_private_ABI':True})]
 profiles=[]
 for name,purpose,target,folder,source,receipts,scope in definitions:profiles.append({'profile':name,'purpose':purpose,'target':target,'execution_scope':'source_emulated_observed' if target==A64 else 'source_local_observed','source':exact(root,folder,source),'evidence':[exact(root,folder,f) for f in receipts],'explicit_scope':scope,'ordinary_default':False,'installed_qualified':False})
 return {'schema':'hepta.runtime.audit.finite-machine-source-catalogue.v1','hepta_source_commit':COMMIT,'hepta_source_tree':TREE,'profiles':profiles,'installed_registered_mcp':False,'production_activated':False}
def query(m,purpose,target,scope):
 if purpose not in {p['purpose'] for p in m['profiles']} or target not in (X64,A64) or scope not in ('source_local_observed','source_emulated_observed'):return None
 if (target==X64)!=(scope=='source_local_observed'):return None
 return {'profiles':[p for p in m['profiles'] if p['purpose']==purpose and p['target']==target and p['execution_scope']==scope],'default_selection':None,'no_execution_or_admission_authority':True,'production':False}
if __name__=='__main__':
 m=make(Path(sys.argv[1]));Path(sys.argv[2]).write_text(json.dumps(m,sort_keys=True,indent=2)+'\n')
