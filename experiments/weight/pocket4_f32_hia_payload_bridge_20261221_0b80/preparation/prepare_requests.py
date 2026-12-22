"""Produce exact official-tool requests from retained refs; never dispatch tools."""
import hashlib,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
PREFIX='wsp0b80-pocket4-f32-hia-payload-v1'
CAT='61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8'
PROFILES={
 'artifact':{'id':'hia-artifact-v1','sha256':'446331ac5e87a161a49a3df0330aabf3d38273b481c4637ebc15ff28635c1d1a'},
 'compiler':{'id':'hia-compiler-v1','sha256':'94bfd4ff8f4710cbbcebcdbec9fc4bc509ddae5e1bf29c22f401dca129bdcc06'},
 'target':{'id':'hia-target-v1','sha256':'7713a9bb956eb35d0b6f0863918f63687b331f475fa4e2e0917d83f52e609538'},
 'backend':{'id':'hia-backend-v1','sha256':'8014880ee9d746896b56ca255831d2722a47cc2a93364eb5a5ef70e4bad6c8ee'},
 'validation':{'id':'hia-validation-v1','sha256':'32cab06e6b8b75e9afb7aea35041e69c6ab002b8084930c8fa6477b07d1f7b32'},
 'lowering':{'id':'hia-lowering-v1','sha256':'d13a846da4b85467a82d2bae42d57bc452f9bc0c468aa945d2f4443cb7a50f29'}}
FILES={'core':'stage.core.json','assembly':'stage.hia','workload':'stage.workload.json','objective':'objective.json','cost':'cost_policy.json'}
def ref(value,context=False):
 assert set(value)==({'id','sha256'} if context else {'id','sha256','uri'})
 assert re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}',value['id'])
 assert re.fullmatch('[0-9a-f]{64}',value['sha256'])
 if not context:assert re.fullmatch('hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}',value['uri'])
 return value
def make(stage,refs):
 prepared=json.loads((ROOT/'INPUT_PREPARATION.json').read_text())
 for name,identity in prepared['files'].items():
  data=(ROOT/name).read_bytes()
  assert len(data)==identity['bytes'] and hashlib.sha256(data).hexdigest()==identity['sha256']
 q={'catalog_sha256':CAT,'request_key':PREFIX+'-'+stage}
 if stage.startswith('artifact-'):
  name=FILES[stage.removeprefix('artifact-')];text=(ROOT/name).read_text();assert len(text)<=65536
  return 'hia_artifact',{**q,'artifact_profile':PROFILES['artifact'],'source':{'kind':'utf8','text':text}}
 def artifact(name):
  r=ref(refs[name])
  if name in FILES:assert r['sha256']==hashlib.sha256((ROOT/FILES[name]).read_bytes()).hexdigest()
  return r
 if stage=='context':
  return 'hia_context',{**q,'compiler_profile':PROFILES['compiler'],'target_profile':PROFILES['target'],
   'baseline_program':artifact('core'),'workload':artifact('workload'),'objective':artifact('objective'),
   'budget':{'max_candidates':2,'max_model_tokens':0,'max_total_wall_ms':600000,'max_native_wall_ms':60000,
             'max_memory_bytes':'268435456','cost_policy':artifact('cost')}}
 q['context']=ref(refs['context'],True)
 if stage=='candidate':
  return 'hia_candidate',{**q,'change':{'kind':'import','format':'hia-asm.v1','source':artifact('assembly')}}
 candidate=artifact('candidate')
 if stage=='verify-core':
  return 'hia_verify',{**q,'candidate':candidate,'base_program':artifact('core'),'validation_profile':PROFILES['validation'],
   'subject':{'kind':'core'},'claims':['core_admission','behavior_equivalence']}
 if stage=='emit':
  return 'hia_emit',{**q,'candidate':candidate,'backend_profile':PROFILES['backend'],'output_kind':'shared',
   'codegen':{'kind':'canonical','lowering_profile':PROFILES['lowering']},'verification_receipts':[artifact('core_verification')]}
 if stage=='verify-native':
  return 'hia_verify',{**q,'candidate':candidate,'base_program':artifact('core'),'validation_profile':PROFILES['validation'],
   'subject':{'kind':'native_artifact','backend_profile':PROFILES['backend'],'native_artifact':artifact('native'),
              'build_receipt':artifact('build_receipt')},'claims':['encoding_check','lowering_refinement']}
 if stage=='evaluate':
  return 'hia_evaluate',{**q,'baseline_artifact':artifact('native'),'candidate_artifact':artifact('native'),
   'build_receipt':artifact('build_receipt'),'verification_receipts':[artifact('core_verification'),artifact('native_verification')]}
 raise ValueError('unapproved stage')
if __name__=='__main__':
 assert len(sys.argv) in (2,3)
 refs={} if len(sys.argv)==2 else json.loads(Path(sys.argv[2]).read_text())
 tool,request=make(sys.argv[1],refs)
 print(json.dumps({'tool':tool,'arguments':request},sort_keys=True,separators=(',',':')))
