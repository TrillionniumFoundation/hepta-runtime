#!/usr/bin/env python3
"""Derive the bounded CPython 3.14 upload profile from frozen native inputs."""
import argparse, ast, importlib.util, json, sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
BASE=HERE.parent/'runtime-binary-upload-draft'
META=HERE.parent/'runtime-binary-upload-metadata-draft'
def segment(path,name):
 text=path.read_text()
 node=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name==name)
 return ast.get_source_segment(text,node)+'\n'
def exact(text,before,after,count=1):
 assert text.count(before)==count,(before,text.count(before),count)
 return text.replace(before,after)
def literal(name,text):
 raw=text.encode();result='def '+name+'(w:mutbuf,at:u64) -> u64:\n'
 whole=len(raw)//8*8
 for at in range(0,whole,8):result+=f'    put(w,at+{at},{int.from_bytes(raw[at:at+8],"little")})\n'
 for at in range(whole,len(raw)):result+=f'    store(w,at+{at},{raw[at]})\n'
 return result+f'    return at+{len(raw)}\n'
def json_delta():
 parse=segment(BASE/'json-value-author/authoring/parser.pseudo','parse')
 parse=exact(parse,
  '                at = space(s,at+1,get(w,END))\n                put(w,CURSOR,at)\n                put(w,parent+40,',
  '                comma_at = at\n                at = space(s,at+1,get(w,END))\n                if at < get(w,END) and character(s,at) == 93:\n                    return error(w,22,comma_at)\n                put(w,CURSOR,at)\n                put(w,parent+40,')
 parse=exact(parse,
  '                    at = space(s,at+1,get(w,END))\n                    put(w,CURSOR,at)\n                if at == get(w,END)',
  '                    comma_at = at\n                    at = space(s,at+1,get(w,END))\n                    if at < get(w,END) and character(s,at) == 125:\n                        return error(w,23,comma_at)\n                    put(w,CURSOR,at)\n                if at == get(w,END)')
 report=segment(BASE/'json-value-author/authoring/compare.pseudo','report_error')
 report=exact(report,'    if code <= 9:\n','    if code <= 9 or code == 22 or code == 23:\n')
 report=exact(report,'        else:\n            at = extra_data(w,at)\n',
  '        elif code == 22 or code == 23:\n            at = trailing_comma(w,at,code)\n        else:\n            at = extra_data(w,at)\n')
 helper='def trailing_comma(w:mutbuf,at:u64,code:u64) -> u64:\n'
 for code,kind in [(22,'array'),(23,'object')]:
  raw=('Illegal trailing comma before end of '+kind).encode()
  helper+=f'    if code=={code}:\n';whole=len(raw)//8*8
  for at in range(0,whole,8):helper+=f'        put(w,at+{at},{int.from_bytes(raw[at:at+8],"little")})\n'
  for at in range(whole,len(raw)):helper+=f'        store(w,at+{at},{raw[at]})\n'
  helper+=f'        return at+{len(raw)}\n'
 helper+='    return at\n'
 return parse+'\n'+report+'\n'+helper
def metadata_delta():
 flow=segment(META/'metadata.pseudo','read_flow')
 flow=exact(flow,'        put(w,296,8192)\n','        put(w,296,131072)\n        put(w,368,1)\n')
 flow=exact(flow,'            block=get(w,824)\n            if negative(block)==0 and block>1:\n                put(w,296,block&4294967295)\n',
  '            if (u32_at(w,792)&61440)!=8192:\n                put(w,368,0)\n            block=get(w,824)\n            if negative(block)==0 and block>131072:\n                if block>8388608:\n                    block=8388608\n                put(w,296,block)\n')
 flow=exact(flow,'    if phase==14:\n        return request(w,o,15,1,9,get(w,104),0,0,0,0)\n',
  '    if phase==14:\n        if get(w,368)==0:\n            put(w,8,16)\n            return NEXT\n        return request(w,o,15,1,9,get(w,104),0,0,0,0)\n')
 flow=exact(flow,'        if get(w,296)>2147483647:\n            return literal(w,6)\n        if get(w,296)==0:\n            put(w,8,20)\n        else:\n            put(w,8,16)\n',
  '        put(w,8,16)\n')
 flow=exact(flow,'        put(w,at+48,9997)\n        put(w,at+56,9997)\n',
  '        put(w,at+48,20000)\n        put(w,at+56,20000)\n')
 return flow
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('upload_profile_source_support',META/'source_support.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
 old_comp_path=BASE/'retained-json/qualification/python_json_value/v2/final/native/python_json_value_composition.json'
 old_comp=json.loads(old_comp_path.read_bytes());delta=json_delta()
 specs=[('json-value',BASE/'json-value-safe-v1/binary_upload_json_value_safe.hepta',BASE/'json-value-safe-v1/binary_upload_json_value_safe_composition.json'),
        ('receipt-value',BASE/'receipt-value-v8/binary_upload_receipt_value.hepta',BASE/'receipt-value-v8/binary_upload_receipt_value_composition.json'),
        ('metadata',META/'native-v1/binary_upload_metadata.hepta',META/'native-v1/binary_upload_metadata_composition.json')]
 results=[]
 for name,source_path,composition_path in specs:
  source=source_path.read_bytes();comp=json.loads(composition_path.read_bytes())
  if name=='metadata':
   names=comp['names'];constants=comp['constants'];pseudo=metadata_delta()
  else:
   imports=comp['imports_inverse_ast_exact']
   names={alias:imports[fid]['destination'] for alias,fid in old_comp['aliases'].items() if fid in imports}
   names.update(comp.get('names',{}));constants=old_comp['constants'];pseudo=delta
  raw,names,proof=support.compile_delta(api,source,names,pseudo,constants,'runtime_upload_314_'+name.replace('-','_'))
  proof.update(schema='hepta.runtime.upload-cpython314-delta.author.v1',profile='CPython 3.14.4 bounded upload callsites',
   base_source=dict(path=str(source_path),**support.identity(source)),base_composition=dict(path=str(composition_path),**support.identity(composition_path.read_bytes())),
   author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),names=names,constants=constants,
   changed_aliases=[node.name for node in ast.parse(pseudo).body],frozen_312_sources_modified=False,
   official_sources={path.name:support.identity(path.read_bytes()) for path in sorted((HERE/'cpython').iterdir())},
   native_executed=False,actual_target_profile_qualified=False,public_route_qualified=False)
  folder=a.output/name;folder.mkdir()
  (folder/(name+'.hepta')).write_bytes(raw)
  (folder/'composition.json').write_bytes(support.ENCODE(proof))
  (folder/'delta.pseudo').write_text(pseudo)
  results.append(dict(name=name,**{key:proof[key] for key in ['source','functions','blocks','operations','changed_aliases']}))
 (a.output/'AUTHORING.json').write_bytes(support.ENCODE(results))
 print(json.dumps(results,sort_keys=True),flush=True)
if __name__=='__main__':main()
