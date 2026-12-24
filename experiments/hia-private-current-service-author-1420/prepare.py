#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private explicit current Runtime service author source preparation, not compiler admission."""
import argparse,ast,hashlib,json,os,re,stat,subprocess,sys,types
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07';TREE='2db532e7d7aeb2adb1ca565801fc9e9afc00a695'
OLD='native/public_hia_service_current_sources.json';NEW='native/private_current_service_sources_1420.json';PREFIX='authoring/public_hia_service_current'
CONTRACT='docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json';BUILDER='scripts/public_hia_service_external.py'
ADAPTER='tools/generate_hia_mcp_service_sealed_config.py'
ADAPTER_SOURCE='examples/hia_bootstrap/mcp_service_sealed_config_bootstrap_v1.hepta'
ADAPTER_PROOF='docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def record(raw,mode=0o644):return {**pin(raw),'mode':mode}
def canon(d):return (json.dumps(d,sort_keys=True,indent=2)+'\n').encode()
def git(root,*a):return subprocess.check_output(['git','-C',str(root),*a])
def capture(root,name):
 p=root/name;assert p.is_file() and not p.is_symlink() and not any(v.is_symlink() for v in p.parents)
 raw=p.read_bytes();assert raw==git(root,'show','HEAD:'+name);return raw
def put(root,n,raw,mode=0o644):
 p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(mode)
def mod(path):
 m=types.ModuleType('original_service_author_builder');m.__file__=str(path);exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),m.__dict__);return m
def regenerate(root,out):
 b=mod(root/BUILDER);manifest=json.loads(b.read_regular(root/NEW));before=b.admit(root,manifest);b.current_author_contract(manifest,before)
 upstream=root/PREFIX;b.CapturedAuthors(upstream,before,manifest['absent_inputs']).install()
 from tools import generate_hia_mcp_service_sealed_config as sealed
 results=sealed.outputs(upstream);assert set(results)=={ADAPTER_SOURCE,ADAPTER_PROOF}
 assert b.admit(root,manifest)==before
 out.mkdir(mode=0o700)
 for n,raw in results.items():put(out,n,raw)
 print(json.dumps({n:pin(raw) for n,raw in results.items()},sort_keys=True))
def definition(raw,name):
 module=ast.parse(raw);x=next(v for v in module.body if isinstance(v,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in v.targets));return ast.literal_eval(x.value)
def derive_adapter(raw,new_inputs):
 old_base=definition(raw,'BASE_SOURCE');old_pins=definition(raw,'PINS');assert old_base=='03b2e88c5c4b512d72331cc9870909ef59ea5556'
 changed={n for n,p in old_pins.items() if tuple(new_inputs[n])!=tuple(p)};assert changed=={'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json','examples/hia_bootstrap/mcp_service_bootstrap.hepta'}
 text=raw.decode();edits=[("BASE_SOURCE = '"+old_base+"'","BASE_SOURCE = '"+CORE+"'")]
 for n in sorted(changed):
  size,digest=old_pins[n];newsize,newdigest=new_inputs[n];pattern=re.compile(r"('"+re.escape(n)+r"': \()"+str(size)+r"(,\s*)'"+digest+r"'(\))");found=pattern.search(text);assert found and len(pattern.findall(text))==1
  old=found.group(0);new=found.group(1)+str(newsize)+found.group(2)+"'"+newdigest+"'"+found.group(3);edits.append((old,new))
 for old,new in edits:assert text.count(old)==1;text=text.replace(old,new,1)
 inverse=text
 for old,new in reversed(edits):assert inverse.count(new)==1;inverse=inverse.replace(new,old,1)
 assert inverse.encode()==raw and definition(text.encode(),'BASE_SOURCE')==CORE
 assert definition(text.encode(),'PINS')=={k:tuple(v) for k,v in new_inputs.items()}
 a=ast.parse(raw);b=ast.parse(text.encode())
 def functional(tree):return [ast.dump(x,include_attributes=False) for x in tree.body if not (isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id in ('BASE_SOURCE','PINS') for t in x.targets))]
 assert functional(a)==functional(b),'functional adapter source differs beyond explicit profile pins'
 return text.encode(), [{'old':x,'new':y} for x,y in edits]
def run(args):
 r=args.runtime.resolve();h=args.core.resolve();out=args.output.absolute();assert not out.exists()
 assert git(r,'rev-parse','HEAD').strip().decode()==RUNTIME and not git(r,'status','--porcelain')
 assert git(h,'rev-parse','HEAD').strip().decode()==CORE and git(h,'rev-parse','HEAD^{tree}').strip().decode()==TREE and not git(h,'status','--porcelain')
 out.mkdir(mode=0o700);candidate=out/'candidate-runtime-hia';candidate.mkdir(mode=0o700)
 old_raw=capture(r,'hia/'+OLD);old=json.loads(old_raw);cr=capture(h,CONTRACT);c=json.loads(cr);assert len(c['files'])==220 and c['author_closure']['canonical_role_count']==64 and c['author_closure']['canonical_unique_sources']==62
 assert c['external_runtime_adapters']==old['runtime_adapters'] and c['absent_inputs']==old['absent_inputs']
 m=dict(old);m['reviewed_source']=CORE;m['reviewed_source_tree']=TREE;m['current_author_contract']={'path':CONTRACT,**pin(cr)}
 m['files']=dict(c['files']);m['files'][CONTRACT]=record(cr)
 for n,want in c['files'].items():
  raw=capture(h,n);assert record(raw,want['mode'])==want and git(h,'ls-tree','HEAD','--',n).startswith((('100755' if want['mode']&0o111 else '100644')+' blob ').encode());assert stat.S_IMODE((h/n).stat().st_mode) in (0o600,want['mode']);put(candidate,PREFIX+'/'+n,raw,want['mode'])
 put(candidate,PREFIX+'/'+CONTRACT,cr)
 for n in old['runtime_adapters']:
  raw=capture(r,'hia/'+PREFIX+'/'+n);assert record(raw)==old['files'][n];m['files'][n]=record(raw);put(candidate,PREFIX+'/'+n,raw)
 for n,want in old['runtime_files'].items():
  raw=capture(r,'hia/'+n);assert record(raw,stat.S_IMODE((r/'hia'/n).stat().st_mode))==want;put(candidate,n,raw,want['mode'])
 braw=capture(r,'hia/'+BUILDER);put(candidate,BUILDER,braw);m['source_file_count']=len(m['files']);assert len(m['files'])==224
 out_old=out/'old-pin-refusal';put(candidate,NEW,canon(m))
 cmd=[sys.executable,'-I','-B',str(candidate/BUILDER),'--admit-authors',str(candidate),str(out_old),'--external-sources',NEW]
 first=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
 (out/'old-pin-refusal.stdout').write_bytes(first.stdout);(out/'old-pin-refusal.stderr').write_bytes(first.stderr)
 assert first.returncode!=0 and b'complete prior service source differs: docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json' in first.stderr and not out_old.exists(),first.stderr[-1200:]
 old_adapter=(candidate/PREFIX/ADAPTER).read_bytes();old_pins=definition(old_adapter,'PINS');new_inputs={n:(m['files'][n]['bytes'],m['files'][n]['sha256']) for n in old_pins}
 adapted,edits=derive_adapter(old_adapter,new_inputs);put(candidate,PREFIX+'/'+ADAPTER,adapted);m['files'][ADAPTER]=record(adapted);put(candidate,NEW,canon(m))
 regen_out=out/'derived-adapter';cmd=[sys.executable,'-I','-B',str(Path(__file__).resolve()),'--regenerate',str(candidate),'--output',str(regen_out)]
 z=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120);(out/'regen.stdout').write_bytes(z.stdout);(out/'regen.stderr').write_bytes(z.stderr)
 assert z.returncode==0 and not z.stderr,z.stderr[-1500:]
 for n in (ADAPTER_SOURCE,ADAPTER_PROOF):
  raw=(regen_out/n).read_bytes();put(candidate,PREFIX+'/'+n,raw);m['files'][n]=record(raw)
 put(candidate,NEW,canon(m))
 final=out/'stock-current-authors';cmd=[sys.executable,'-I','-B',str(candidate/BUILDER),'--admit-authors',str(candidate),str(final),'--external-sources',NEW]
 z=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120);(out/'authors.stdout').write_bytes(z.stdout);(out/'authors.stderr').write_bytes(z.stderr);assert z.returncode==0 and not z.stderr,z.stderr[-1500:]
 raw=(final/'authors.json').read_bytes();a=json.loads(raw);assert a['status']=='COMPLETE_CURRENT_AUTHORS_REPRODUCED' and len(a['original_component_roles'])==64 and len(a['original_components'])==62 and a['all_64_original_component_authors_exact'] is True and a['sealed_bootstrap_inverse_exact'] is True and a['inherited_state_inverse_exact'] is True and a['all_three_original_packers_exact'] is True
 assert a['original_component_roles']==c['author_closure']['roles'] and json.loads(z.stdout)=={'status':a['status'],'report':pin(raw)}
 # Ensure actual current role/manifest bytes unchanged, all explicit captured source members.
 for n,want in m['files'].items():assert record((candidate/PREFIX/n).read_bytes(),stat.S_IMODE((candidate/PREFIX/n).stat().st_mode))==want
 for n,want in m['runtime_files'].items():assert record((candidate/n).read_bytes(),stat.S_IMODE((candidate/n).stat().st_mode))==want
 assert not git(r,'status','--porcelain') and not git(h,'status','--porcelain')
 olddomain=set(old['files'])-set(old['runtime_adapters'])-{CONTRACT};newdomain=set(c['files'])
 proof={'schema':'hepta.runtime.private-current-service-author-repair-1420.v1','runtime':RUNTIME,'core':CORE,'tree':TREE,'old_manifest':pin(old_raw),'source_contract':pin(cr),'stock_builder':pin(braw),'explicit_manifest':pin((candidate/NEW).read_bytes()),'old_source_domain':len(olddomain),'new_source_domain':len(newdomain),'added_members':sorted(newdomain-olddomain),'changed_members':sorted(n for n in olddomain&newdomain if old['files'][n]!=c['files'][n]),'complete_manifest_files':len(m['files']),'runtime_files_unchanged':len(m['runtime_files']),'actual_original_old_pin_refusal':True,'derived_adapter':pin(adapted),'adapter_edits':edits,'derived_adapter_source':m['files'][ADAPTER_SOURCE],'derived_adapter_proof':m['files'][ADAPTER_PROOF],'stock_current_author_report':pin(raw),'actual_stock_author_status':json.loads(z.stdout)['status'],'actual_current_canonical_roles':64,'actual_current_canonical_unique_sources':62,'actual_stock_source_authors_reproduced':True,'compiler_admitted':False,'native_target_execution':False,'fresh_runtime_service_compiled':False,'ordinary_owner_active':False,'production_activated':False}
 # Keep stock authors report identity from actual file, not loop last source.
 proof['stock_current_author_report']=pin((final/'authors.json').read_bytes())
 (out/'PUBLIC_SUMMARY.json').write_bytes(canon(proof));print(json.dumps(proof,sort_keys=True))
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path);p.add_argument('--core',type=Path);p.add_argument('--regenerate',type=Path);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
 if args.regenerate is not None:regenerate(args.regenerate.resolve(),args.output.absolute())
 else:run(args)
