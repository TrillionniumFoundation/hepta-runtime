#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual private projection -> cursor -> render -> wire, versus current original Rust."""
import argparse,hashlib,json,os,random,struct,subprocess,sys,types,copy
from pathlib import Path
RUNTIME='a18a0db39a02c1d2ab79e27168cd7b43bcb520d4'
CORE='804e19ddb20f96d9b4bcc5eac35ea0e561ba8701'
EXPERIMENT='d56efcdb9556e6efc8b969eb87a833fb7b93ab25'
PREFIX='experiments/hia_process_list_page_projection_v1/'
U64=(1<<64)-1
def require(ok,msg):
 if not ok:raise ValueError(msg)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def enc(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def git(root,*args):return subprocess.check_output(['git','-C',str(root),*args])
def run(a):
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 require(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'ambient HIA selectors refused')
 r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);proj=a.projection_sources.resolve(strict=True);prior=a.projection_evidence.resolve(strict=True);refroot=a.renderer_reference.resolve(strict=True);out=a.output.absolute()
 require(git(r,'rev-parse','HEAD').decode().strip()==RUNTIME and not git(r,'status','--porcelain'),'exact Runtime required')
 require(git(h,'rev-parse','HEAD').decode().strip()==CORE and not git(h,'status','--porcelain'),'exact Core required')
 require(not out.exists() and r not in out.parents and h not in out.parents,'new external evidence path required');out.mkdir(mode=0o700,parents=True)
 cap={}
 def read(p):
  raw=p.read_bytes();require(p.is_file() and not p.is_symlink(),'ordinary source required')
  require(cap.setdefault(p,raw)==raw,'source changed');return raw
 def module(path,name):
  m=types.ModuleType(name);m.__file__=str(path);exec(compile(read(path),str(path),'exec',dont_inherit=True),m.__dict__);return m
 published={}
 for name in ('author.py','project.pseudo','projection.hepta','qualify.py','reference.rs.in','COMPOSITION.json','PUBLIC_SUMMARY.json','README.md'):
  raw=read(proj/name);require(raw==git(r,'show',EXPERIMENT+':'+PREFIX+name),'published projection source differs '+name);published[name]=pin(raw)
 pub=json.loads(read(proj/'PUBLIC_SUMMARY.json'));oldreport=read(prior/'REPORT.json');require(pin(oldreport)==pub['raw_report'],'previous actual projection proof differs')
 old=json.loads(oldreport)
 require(old['runtime']==RUNTIME and old['hepta']==CORE and old['source']==pin(read(proj/'projection.hepta')),'projection custody mismatch')
 projection=module(proj/'qualify.py','current_private_projection')
 psource=read(proj/'projection.hepta')
 rust_proj=prior/'reference-rust';require(pin(read(rust_proj))==old['original_oracle']['binary'],'actual original projection oracle differs')
 b1=prior/'B1.image.bin';b2=prior/'B2.image.bin'
 require(read(b1)==read(b2) and pin(read(b2))==old['compilers']['fresh_B1_B2'],'actual current compiler fixed point differs')
 hia=r/'hia';base=hia/'authoring/public_process_list_page_render_v1';companion=hia/'authoring/public_process_list_page_v1'
 for path in (base/'cases.py',base/'qualify.py',base/'reference.py',companion/'qualify.py',companion/'custody.py'):
  require(read(path)==git(r,'show','HEAD:'+str(path.relative_to(r))),'current original helper differs '+str(path))
 cases=module(base/'cases.py','current_page_cases');qual=module(base/'qualify.py','current_page_qualify');reference=module(base/'reference.py','current_page_reference');cursor_ref=module(companion/'qualify.py','current_cursor_qualify')
 custody_mod=module(companion/'custody.py','current_page_custody')
 custody=custody_mod.CoreCustody(h,CORE,out,Path(__file__),read(Path(__file__)),read(companion/'custody.py'))
 receipt=json.loads(read(refroot/'RECEIPT.json'));render_rust=refroot/'reference-rust'
 require(receipt['original_runtime']==RUNTIME and receipt['dependencies']==102 and receipt['original_locked_dependency_identities_equal'] and receipt['complete_original_render_file_equal_historical'] and pin(read(render_rust))==receipt['binary'],'actual original rendered SDK reference differs')
 for n,p in receipt['original_source_files'].items():require(pin(read(r/n))==p,'current original renderer input changed '+n)
 from tools.qualify_hia_selfhost import compile_stage
 native={};images={}
 for label,name,expected in [('cursor','process_list_page_cursor_v1.hepta',qual.CURSOR),('render','process_list_page_render_v1.hepta','3176d6e6afe8acfbbf4d9422fc35b6a7e3043f48f3d331f8051175e38820c2bc'),('wire','process_list_page_wire_v1.hepta',qual.WIRE)]:
  path=hia/'native'/name;source=read(path);require(source==git(r,'show','HEAD:'+str(path.relative_to(r))) and pin(source)['sha256']==expected,'current native component differs')
  img,rec=compile_stage(out,label,b2,source);native[label]=qual.Native(img.read_bytes());images[label]={'source':pin(source),'image':pin(img.read_bytes()),'compile_receipt':pin((out/(label+'.receipt.json')).read_bytes())}
 img,rec=compile_stage(out,'projection',b2,psource)
 require(pin(img.read_bytes())==old['compilers']['selfhost_image'],'fresh projection image differs')
 native_projection=projection.Native.flat(img.read_bytes());images['projection']={'source':pin(psource),'image':pin(img.read_bytes()),'compile_receipt':pin((out/'projection.receipt.json').read_bytes())}
 # Exact actual original cursor functions, current complete Git source.
 cache_path='src/mcp/runtime/jobs_inventory_cache.rs';cfg_path='src/mcp/runtime/config.rs'
 cache=read(r/cache_path);cfg=read(r/cfg_path)
 require(cache==git(r,'show','HEAD:'+cache_path) and cfg==git(r,'show','HEAD:'+cfg_path),'current cursor source changed')
 defs=[cursor_ref.block(cache.decode(),"enum Cursor<'a>"),cursor_ref.block(cache.decode(),'fn valid_token('),cursor_ref.block(cache.decode(),'fn checked_cursor('),cursor_ref.block(cfg.decode(),'pub fn valid_name(')]
 rustsrc=(cursor_ref.RUST_PRELUDE+'\n\n'.join(defs)+cursor_ref.RUST_MAIN).encode();(out/'cursor-original.rs').write_bytes(rustsrc)
 rust=a.rustc.resolve(strict=True);version=subprocess.check_output([str(rust),'--version']).decode().strip();require(version.startswith('rustc 1.95.0 '),'wrong pinned Rust')
 cursor_exe=out/'cursor-original';subprocess.run([str(rust),'--edition=2021','-O',str(out/'cursor-original.rs'),'-o',str(cursor_exe)],check=True,timeout=90)
 cursor_pairs=[]
 def cursor_test(requests,label):
  material=''.join(f"{int(c['limit'] is not None)}\t{c['limit'] or 0}\t{int(c['cursor'] is not None)}\t{(c['cursor'] or '').encode().hex()}\n" for c in requests)
  proc=subprocess.run([str(cursor_exe)],input=material,capture_output=True,text=True,check=True,timeout=30)
  observed=proc.stdout.split('\n');require(observed[-1]=='' and len(observed)-1==len(requests),'original cursor result count differs')
  decoded=[]
  for case,expected in zip(requests,observed[:-1],strict=True):
   raw=cursor_ref.frame(case);code,body=native['cursor'].call(raw,80)
   require(code==80,'native cursor refused valid typed framing');actual=cursor_ref.decoded(raw,body)
   require(actual==expected,'actual original cursor result differs: '+label)
   cursor_pairs.append({'label':label,'input':pin(raw),'output':pin(body),'original':pin(expected.encode()),'semantic_refusal':actual.startswith('err\t')})
   decoded.append((actual,struct.unpack('<10Q',body),raw))
  return decoded
 # Original finite cursor corpus rerun on current exact sources before join.
 corpus=cursor_ref.cases();cursor_test(corpus,'original-current-cursor-corpus')
 corpus_count=len(corpus)
 projp=subprocess.Popen([str(rust_proj)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 result=[];flow_rows=[]
 def project(rows,host,label):
  raw=projection.frame([(x['id'],x['host'],x['created_unix_ms']) for x in rows],host)
  original=projection.rust_observe(projp,raw);status,n=struct.unpack('<2Q',original[8:24])
  code,actual=native_projection.call(raw,len(original)+13,n*16+7,n*16)
  require(code==len(original) and actual==original,'projected original row permutation differs '+label)
  row={'label':label,'input':pin(raw),'output':pin(actual),'status':status,'selected':n}
  flow_rows.append(row)
  if status==1:return None,None
  actual_i=struct.unpack('<'+'Q'*n,actual[24:]);expected_i=struct.unpack('<'+'Q'*n,original[24:])
  return [rows[i] for i in actual_i],[rows[i] for i in expected_i]
 def synth_rows(count,wide_filtered=True,long=True):
  x=cases.base(count)['rows']
  for i,row in enumerate(x):
   row['host']='rog' if i%5 else 'other'
   if long:row['launch_state']='\x00\"中'*1300
   if wide_filtered and row['host']!='rog':row['created_unix_ms']=1<<127
  random.Random(20261224+count).shuffle(x)
  return x
 try:
  for captured in (False,True):
   for limit in (None,1,3,128):
    label=f'flow-{captured}-{limit}'
    cursor,words,raw=cursor_test([{'limit':limit,'cursor':None}],label+'-first')[0]
    require(cursor.startswith('ok\t0\t'),'first page cursor not admitted')
    rows=synth_rows(21);native_rows,original_rows=project(rows,'rog',label)
    require(native_rows==original_rows and native_rows is not None,'selected row projection domains differ')
    current=cases.base(0,captured);current.update(name=label,rows=native_rows,source_records=len(rows),limit=words[8],after=None)
    original_case=copy.deepcopy(current);original_case['rows']=original_rows
    visited=[];pages=[]
    while True:
     oracle=reference.invoke(render_rust,[original_case],out,label+'-'+str(len(pages)))[0]
     require(oracle['status']=='ok','original projected page refused')
     reply=qual.compare_render(native['render'],native['wire'],current,oracle,cases.frame)
     text=bytes.fromhex(reply['text']);wire=bytes.fromhex(reply['wire']);value=json.loads(text)
     visited.extend(x['id'] for x in value['jobs'])
     pages.append({'text':pin(text),'wire':pin(wire),'count':len(value['jobs']),'more':value['has_more'],'selected_after':current['after']})
     if not value['has_more']:break
     cursor,words,raw=cursor_test([{'limit':limit,'cursor':value['next_cursor']}],label+'-next')[0]
     require(words[1]==0 and words[2]==(2 if captured else 1) and raw[words[3]:words[3]+words[4]].decode()==current['token'],'actual referred cursor token/profile differs')
     after=raw[words[5]:words[5]+words[6]].decode();current['after']=after;original_case['after']=after
     require(len(pages)<=len(native_rows)+1,'no progress')
    require(visited==[x['id'] for x in original_rows],'page traversal lost/repeated original selected row')
    result.append({'label':label,'kind':'fixed typed snapshot traversal','source_rows':len(rows),'selected_rows':len(native_rows),'pages':pages,'all_original_bytes_equal':True})
  # Explicit typed projection refusal stops before render/wire.
  for label,rows,host in [('empty-filter',synth_rows(3),'absent'),('selected-wide',synth_rows(3),'other'),('empty-original',[],None)]:
   cursor_test([{'limit':None,'cursor':None}],label+'-first')
   actual,expected=project(rows,host,label)
   if actual is None:
    require(label=='selected-wide','unexpected range refusal');result.append({'label':label,'kind':'original selected-width refusal before render/wire','all_original_bytes_equal':True});continue
   case=cases.base(0);case.update(name=label,rows=actual,source_records=len(rows),limit=128)
   refcase={**case,'rows':expected};oracle=reference.invoke(render_rust,[refcase],out,label)[0]
   reply=qual.compare_render(native['render'],native['wire'],case,oracle,cases.frame)
   require(oracle['status']=='ok' and json.loads(bytes.fromhex(reply['text']))['jobs']==[],'empty selected page differs')
   result.append({'label':label,'kind':'empty selected complete page','text':pin(bytes.fromhex(reply['text'])),'wire':pin(bytes.fromhex(reply['wire'])),'all_original_bytes_equal':True})
  for label,limit,cursor in [('invalid-limit-first',0,'malformed'),('invalid-cursor-first',1,'malformed')]:
   before=native_projection.calls;c=cursor_test([{'limit':limit,'cursor':cursor}],label)[0];require(c[0].startswith('err\t') and native_projection.calls==before,'cursor refusal did not stop before projection')
   result.append({'label':label,'kind':'original typed cursor refusal precedes projection','all_original_bytes_equal':True})
  for label,after,state in [('missing-selected-id','missing','a'*70000),('oversize-selected-row',None,'a'*70000)]:
   cursor_token=None if after is None else cases.base()['token']+':'+after
   cursor_test([{'limit':1,'cursor':cursor_token}],label+'-cursor')
   rows=cases.base(1)['rows'];rows[0]['launch_state']=state
   actual,expected=project(rows,None,label)
   case=cases.base(0);case.update(name=label,rows=actual,source_records=1,limit=1,after=after)
   oracle=reference.invoke(render_rust,[{**case,'rows':expected}],out,label)[0]
   old_wire=native['wire'].calls;reply=qual.compare_render(native['render'],native['wire'],case,oracle,cases.frame)
   require(oracle['status']=='error' and native['wire'].calls==old_wire,'original renderer refusal did not stop before wire')
   result.append({'label':label,'kind':'original pure renderer refusal','error':oracle['error'],'all_original_bytes_equal':True})
  projp.stdin.close();require(projp.wait(timeout=30)==0,'original projection oracle failed')
 finally:
  if projp.poll() is None:projp.kill();projp.wait()
 require(all(p.read_bytes()==raw for p,raw in cap.items()),'captured actual source or artifact changed during composed qualification')
 require(not git(r,'status','--porcelain') and git(r,'rev-parse','HEAD').decode().strip()==RUNTIME,'Runtime changed during qualification')
 report={'schema':'hepta.runtime.private-process-list-page-composed-v1','runtime':RUNTIME,'core':CORE,'projection_experiment':EXPERIMENT,'core_custody':custody.finish(),'published_projection_sources':published,'previous_projection_actual_proof':pin(oldreport),'fresh_current_images':images,'original_sdk_receipt':pin(read(refroot/'RECEIPT.json')),'original_cursor':{'source':pin(rustsrc),'binary':pin(cursor_exe.read_bytes()),'rustc':version,'source_inputs':{cache_path:pin(cache),cfg_path:pin(cfg)},'definitions':[pin(v.encode()) for v in defs]},'counts':{'original_cursor_corpus':corpus_count,'cursor_total':native['cursor'].calls,'cursor_semantic_refusals':sum(p['semantic_refusal'] for p in cursor_pairs),'projection_total':native_projection.calls,'render_total':native['render'].calls,'wire_total':native['wire'].calls,'fixed_snapshot_traversals':sum('pages' in r for r in result),'complete_traversal_pages':sum(len(r.get('pages',[])) for r in result),'complete_traversal_rows':sum(r.get('selected_rows',0) for r in result)},'flows':result,'projection_observations':flow_rows,'cursor_comparisons':cursor_pairs,'scope':'fixed typed already-observed snapshot with explicit fixture token/fingerprint/lease/interval fields; no source validation physical owner, pending state, lease publication, normal MCP dispatcher, or installation','production_activated':False,'native_public_registration':False}
 (out/'REPORT.json').write_bytes(enc(report));print(json.dumps(report['counts'],sort_keys=True))
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','projection-sources','projection-evidence','renderer-reference','rustc','output'):p.add_argument('--'+n,type=Path,required=True)
 run(p.parse_args())
