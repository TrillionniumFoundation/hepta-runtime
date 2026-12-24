"""Offline tool-style projection. Not a registered MCP endpoint or execution service."""
import json,sys
from pathlib import Path
from discover import make,query
TOOL={'name':'hia_source_data_profiles','description':'Read only the exact locally observed native HIA data application source candidates and evidence; no execution or admission authority. AArch64 results are emulated only.',
'inputSchema':{'type':'object','properties':{'operation':{'enum':['size','canonical_bytes']},'target':{'enum':['x86_64-unknown-linux-gnu','aarch64-unknown-linux-gnu']},'scope':{'enum':['source_local_observed','source_emulated_observed']},'wire_bytes':{'type':'integer','minimum':0,'maximum':1048576},'stage_bytes':{'type':'integer','minimum':0,'maximum':1048576}},'required':['operation','target','scope','wire_bytes'],'additionalProperties':False}}
def dispatch(manifest,request):
 """Pure local tool shape, no socket, process, file-system operation or execution from arguments."""
 if type(request) is not dict or set(request)!={'name','arguments'} or request['name']!=TOOL['name']:return {'status':'REFUSED','reason':'unknown_tool'}
 a=request['arguments'];required=set(TOOL['inputSchema']['required']);allowed=set(TOOL['inputSchema']['properties'])
 if type(a) is not dict or not required<=set(a)<=allowed:return {'status':'REFUSED','reason':'argument_shape'}
 if 'stage_bytes' in a and type(a['stage_bytes']) is not int:return {'status':'REFUSED','reason':'argument_shape'}
 result=query(manifest,**a)
 if result is None:return {'status':'REFUSED','reason':'source_observation_scope'}
 return {'status':'SOURCE_CANDIDATES_ONLY','result':result}
def cli(root,manifest,request):
 manifest_data=Path(manifest).read_bytes();actual=make(Path(root))
 if manifest_data!=(json.dumps(actual,sort_keys=True,indent=2)+'\n').encode():raise ValueError('exact source manifest mismatch')
 if request=='--describe':return {'tools':[TOOL],'registered_or_installed':False}
 def unique(rows):
  x={}
  for k,v in rows:
   if k in x:raise ValueError('duplicate request field')
   x[k]=v
  return x
 v=json.loads(Path(request).read_bytes(),object_pairs_hook=unique)
 return dispatch(actual,v)
if __name__=='__main__':print(json.dumps(cli(*sys.argv[1:4]),sort_keys=True))
