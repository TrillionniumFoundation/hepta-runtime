#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual current streaming fingerprint and read-only owner candidate checks."""
import argparse,copy,hashlib,json,os,random,struct,subprocess,sys,types
from pathlib import Path
U64=(1<<64)-1
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def enc(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def mod(path,name):
 m=types.ModuleType(name);m.__file__=str(path);exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),m.__dict__);return m
def fp_frame(rows,host,namespace):
 raw=bytearray(64+64*len(rows))
 def add(s):
  b=s.encode()
  if not b:return (0,0)
  n=len(raw);raw.extend(b);return n,len(b)
 hp=add(host) if host is not None else (0,0);ns=add(namespace)
 struct.pack_into('<8s7Q',raw,0,b'PJSFQ001',len(rows),int(host is not None),*hp,*ns,0)
 for i,x in enumerate(rows):
  ident=add(x['id']);hostspan=add(x['host']);launch=add(x['launch_state'])
  struct.pack_into('<8Q',raw,64+i*64,x['created_unix_ms'],{'isolated':0,'operator':1}[x['execution_mode']],*ident,*hostspan,*launch)
 return bytes(raw)
def owner_frame(facts,selected,decoded):
 root_equal=bool(facts['root_equal']);expired=bool(facts['expired'])
 after=decoded['after'];request_token=decoded['token'];requested_capture=decoded['captured']
 rows=selected['rows'];raw=bytearray(152+16*len(rows))
 def add(s):
  if s is None:return (0,0)
  b=s.encode()
  if not b:return (0,0)
  n=len(raw);raw.extend(b);return n,len(b)
 cand_host=add(selected['host']);req_host=add(selected['request_host']);token=add(selected['token']);request=add(request_token);after_span=add(after)
 words=[int(root_equal),int(expired),int(selected['captured']),int(requested_capture),int(selected['host'] is not None),int(selected['request_host'] is not None),*cand_host,*req_host,*token,*request,*after_span,len(rows),0]
 require(len(words)==18,'owner frame header');struct.pack_into('<8s18Q',raw,0,b'PJOCQ001',*words)
 for i,row in enumerate(rows):struct.pack_into('<2Q',raw,152+i*16,*add(row['id']))
 return bytes(raw)
def row(ident='a',host='rog',ts=0,mode='isolated',state='launched'):
 return {'id':ident,'host':host,'created_unix_ms':ts,'execution_mode':mode,'launch_state':state}
def fp_cases():
 base=[row('a','rog',0),row('b','other',U64,'operator','state')]
 yield 'empty-absent',[],None,''
 yield 'empty-present',[],'',''
 yield 'empty-namespace',[],None,'/private/one'
 yield 'base',base,None,'/private/one'
 yield 'changed-root',base,None,'/private/two'
 yield 'changed-host',base,'rog','/private/one'
 yield 'changed-order',list(reversed(base)),None,'/private/one'
 for k,v in [('created_unix_ms',1),('execution_mode','operator'),('host','different'),('id','changed'),('launch_state','different')]:
  x=copy.deepcopy(base);x[0][k]=v;yield 'changed-field-'+k,x,None,'/private/one'
 for c in list(range(256))+[0x7ff,0x800,0xd7ff,0xe000,0xffff,0x10000,0x10ffff,0x2028,0x2029,0x1f642]:
  v=chr(c);yield 'scalar-'+str(c),[row(v,v,c,'operator',v)],v,'before'+v+'after'
 for n in range(192):yield 'block-residue-'+str(n),[row('x'*n,'rog',U64,'operator','a')],None,'n'
 for v in (0,1,9,10,99,100,2**53-1,2**53,2**63,U64):yield 'u64-'+str(v),[row(ts=v)],'rog','n'
 rng=random.Random(20261224);alphabet=['','x','\\','"','\x00','\t','\n','\u2028','中','😀','é','e\u0301','\x1f']
 for i in range(128):
  xs=[row(rng.choice(alphabet)+str(j),rng.choice(alphabet),rng.randrange(U64+1),rng.choice(('isolated','operator')),rng.choice(alphabet)*rng.randrange(0,10)) for j in range(rng.randrange(0,20))]
  yield 'random-'+str(i),xs,rng.choice([None,*alphabet]),rng.choice(alphabet)
 yield 'long-escaped',[row(state='\x00\"\\'*65536)],None,'n'
 yield 'wide-raw',[row(state='x'*(2<<20))],None,'n'
 yield 'many-rows',[row(str(i),'rog',i,'operator' if i%2 else 'isolated','state') for i in range(32768)],'rog','/many'
def run(a):
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 require(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'ambient HIA selectors refused')
 r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute()
 require(not out.exists() and r not in out.parents and h not in out.parents,'external output required');out.mkdir(mode=0o700,parents=True)
 here=Path(__file__).resolve().parent;own={p:p.read_bytes() for p in here.iterdir() if p.suffix in ('.py','.pseudo','.in')}
 auth=mod(here/'author.py','snapshot_fingerprint_source');owner_author=mod(here/'author_owner.py','snapshot_owner_prefix_source')
 fp,proof=auth.derive(r,h,own[here/'fingerprint.pseudo']);guard,gproof=owner_author.derive(r,h,own[here/'owner_prefix.pseudo'])
 (out/'fingerprint.hepta').write_bytes(fp);(out/'FINGERPRINT_COMPOSITION.json').write_bytes(enc(proof));(out/'owner_prefix.hepta').write_bytes(guard);(out/'OWNER_COMPOSITION.json').write_bytes(enc(gproof))
 proj=a.projection_sources.resolve(strict=True);prior=a.projection_evidence.resolve(strict=True)
 ppub=json.loads((proj/'PUBLIC_SUMMARY.json').read_bytes());praw=(prior/'REPORT.json').read_bytes();require(pin(praw)==ppub['raw_report'],'actual previous projection raw report differs');pold=json.loads(praw)
 require(pold['runtime']==auth.RUNTIME and pold['hepta']==auth.CORE,'prior exact source pair differs')
 pmod=mod(proj/'qualify.py','snapshot_projection_native');require(pin((proj/'projection.hepta').read_bytes())==pold['source'],'prior exact projection source differs')
 b1=prior/'B1.image.bin';b2=prior/'B2.image.bin';require(b1.read_bytes()==b2.read_bytes() and pin(b2.read_bytes())==pold['compilers']['fresh_B1_B2'],'same-pair fresh compiler fixed point differs')
 orig_proj=prior/'reference-rust';require(pin(orig_proj.read_bytes())==pold['original_oracle']['binary'],'actual original projection oracle differs')
 hia=r/'hia';base=hia/'authoring/public_process_list_page_render_v1';companion=hia/'authoring/public_process_list_page_v1'
 for path in (base/'cases.py',base/'qualify.py',base/'reference.py',companion/'qualify.py',companion/'custody.py'):
  require(path.read_bytes()==auth.git(r,'show','HEAD:'+str(path.relative_to(r))),'exact current helper differs')
 cases=mod(base/'cases.py','fingerprint_page_cases');pager=mod(base/'qualify.py','fingerprint_page_native');pageref=mod(base/'reference.py','fingerprint_page_reference');cursorref=mod(companion/'qualify.py','fingerprint_cursor_reference');cust=mod(companion/'custody.py','fingerprint_core_custody')
 custody=cust.CoreCustody(h,auth.CORE,out,Path(__file__),Path(__file__).read_bytes(),(companion/'custody.py').read_bytes())
 from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 images={};native={}
 sources={'fingerprint':fp,'owner_prefix':guard,'projection':(proj/'projection.hepta').read_bytes()}
 for role,n,expected in [('cursor','process_list_page_cursor_v1.hepta',pager.CURSOR),('render','process_list_page_render_v1.hepta','3176d6e6afe8acfbbf4d9422fc35b6a7e3043f48f3d331f8051175e38820c2bc'),('wire','process_list_page_wire_v1.hepta',pager.WIRE)]:
  src=auth.capture(r,'hia/native/'+n);require(pin(src)['sha256']==expected,'exact native component differs');sources[role]=src
 for role,src in sources.items():
  image,_=compile_stage(out,role,b2,src);raw=image.read_bytes();images[role]={'source':pin(src),'image':pin(raw),'receipt':pin((out/(role+'.receipt.json')).read_bytes())}
  native[role]=pmod.Native.flat(raw) if role in ('fingerprint','owner_prefix','projection') else pager.Native(raw)
 require(images['projection']['image']==pold['compilers']['selfhost_image'],'fresh projection changed')
 direct={}
 for role in ('fingerprint','owner_prefix'):
  checked=assemble_program(sources[role]);machine=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));path=out/(role+'-direct.so');rec=compile_program_machine(machine,program=checked,output=path,linker='ld')
  require(rec['foreign_buffer_exports']==[['f0',1<<20]],'native Direct ABI differs')
  direct[role]=pmod.Native.direct(path);images[role]['direct_image']=pin(path.read_bytes())
 ref=a.reference.resolve(strict=True);receipt=json.loads((ref/'RECEIPT.json').read_bytes());oracle=ref/'reference-rust'
 require(receipt['runtime']==auth.RUNTIME and receipt['all_identities_match_original_runtime_lock'] and pin(oracle.read_bytes())==receipt['binary'],'original reference receipt differs')
 sdk=a.renderer_reference.resolve(strict=True);sr=json.loads((sdk/'RECEIPT.json').read_bytes());render_rust=sdk/'reference-rust';require(sr['original_runtime']==auth.RUNTIME and pin(render_rust.read_bytes())==sr['binary'],'actual current original SDK reference differs')
 def observe(values):
  data=''.join(json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'))+'\n' for v in values)
  proc=subprocess.run([str(oracle)],input=data,capture_output=True,text=True,check=True,timeout=150)
  lines=proc.stdout.split('\n');require(lines[-1]=='' and len(lines)-1==len(values),'original output missing')
  return [json.loads(line) for line in lines[:-1]]
 comparisons=[];controls=[];owner_rows=[];flow=[]
 def fp_call(rows,host,ns,expected,label):
  raw=fp_frame(rows,host,ns);want=expected['fingerprint'].encode();require(len(want)==64,'original digest length')
  code,body=native['fingerprint'].call(raw,77,1184+11,1184);require(code==64 and body==want,'native original fingerprint differs '+label)
  dr=False
  if len(raw)<=1<<20:
   c,d=direct['fingerprint'].call(raw,77,1184+11,1184);require(c==64 and d==want,'Direct original fingerprint differs '+label);dr=True
  comparisons.append({'label':label,'input':pin(raw),'fingerprint':want.decode(),'direct':dr,'rows':len(rows)})
  return want.decode()
 # Small batches keep original serde fixtures bounded; wide rows tested individually.
 batch=[]
 def do_batch(batch):
  expected=observe([{'rows':v,'host':host,'namespace':ns} for _,v,host,ns in batch])
  for (label,v,host,ns),e in zip(batch,expected,strict=True):fp_call(v,host,ns,e,label)
 for item in fp_cases():
  if item[0] in ('long-escaped','wide-raw','many-rows'):
   if batch:do_batch(batch);batch=[]
   do_batch([item])
  else:
   batch.append(item)
   if len(batch)>=32:do_batch(batch);batch=[]
 if batch:do_batch(batch)
 found={q['label']:q['fingerprint'] for q in comparisons}
 require(len({found[x] for x in ('base','changed-root','changed-host','changed-order','changed-field-created_unix_ms','changed-field-execution_mode','changed-field-host','changed-field-id','changed-field-launch_state')})==9,'content identity mutations collapsed')
 def control(role,label,raw,oc,wc,ret):
  for n in (native[role],direct[role]):
   code,body=n.call(raw,oc,wc,0);require(code==ret and not body,'preflight '+role+' '+label)
  controls.append({'role':role,'label':label,'return':ret})
 def mutate(raw,off,value):
  x=bytearray(raw);struct.pack_into('<Q',x,off,value);return bytes(x)
 good=fp_frame([row()],'rog','n')
 for n in range(64):control('fingerprint','short-output-'+str(n),good,n,1184,0xfffffffe)
 for n in range(64):control('fingerprint','short-input-'+str(n),good[:n],64,1184,0xffffffff)
 for off,value in [(0,0),(8,U64),(16,2),(24,U64),(32,U64),(40,U64),(48,U64),(56,1),(72,2),(80,1),(88,U64),(96,U64),(104,U64),(112,U64),(120,U64)]:control('fingerprint','field-'+str(off),mutate(good,off,value),64,1184,0xffffffff)
 for n in (0,1,32,1024,1183):control('fingerprint','short-work-'+str(n),good,64,n,0xfffffffc)
 # actual original fresh random tokens only from exact compiled Ring source.
 # Actual projection permutation is compared to original Rust projection,
 # then streamed into the fingerprint and the existing page renderer.
 projp=subprocess.Popen([str(orig_proj)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 def project(rows,host):
  frame=pmod.frame([(x['id'],x['host'],x['created_unix_ms']) for x in rows],host);expected=pmod.rust_observe(projp,frame)
  status,n=struct.unpack('<2Q',expected[8:24]);require(status==0,'original expected selected rows');code,body=native['projection'].call(frame,len(expected)+13,n*16+7,n*16);require(code==len(expected) and body==expected,'actual original projection differs')
  return [rows[i] for i in struct.unpack('<'+'Q'*n,body[24:])]
 def cursor(limit,value):
  raw=cursorref.frame({'limit':limit,'cursor':value});code,body=native['cursor'].call(raw,80);require(code==80,'typed cursor rejected')
  text=cursorref.decoded(raw,body);words=struct.unpack('<10Q',body)
  if words[1]!=0:return {'error':text.split('\t',1)[1]}
  return {'kind':words[2],'token':raw[words[3]:words[3]+words[4]].decode(),'after':raw[words[5]:words[5]+words[6]].decode(),'captured':words[2]==2,'limit':words[8]}
 errors={0:'validation_required',1:'inventory snapshot unavailable, expired or invalidated; restart from the first page',2:'inventory cursor protocol mismatch',3:'inventory cursor unavailable'}
 def owner_decision(case,label):
  obs=observe([case])[0];dec=cursor(case['request_limit'],case['request_cursor'])
  if 'error' in dec:
   require(dec['error']==obs['result'],'original typed cursor refusal differs '+label);owner_rows.append({'label':label,'result':obs['result'],'native_guard_invoked':False});return obs
  require(dec['kind'] in (1,2),'only explicit page continuation')
  raw=owner_frame(obs,case,dec);want=obs['result'];code,body=native['owner_prefix'].call(raw,27,7,0);require(code==16 and body[:8]==b'PJOCR001','owner decision shape');status=struct.unpack('<Q',body[8:])[0];require(errors.get(status)==want,'original owner prefix error priority differs '+label)
  c,d=direct['owner_prefix'].call(raw,27,7,0);require(c==code and d==body,'Direct owner prefix differs '+label)
  owner_rows.append({'label':label,'root_equal':obs['root_equal'],'expired':obs['expired'],'result':want,'native_guard_invoked':True,'input':pin(raw),'output':pin(body)})
  return obs
 try:
  unsorted=[row('b','rog',U64),row('c','other',1<<127),row('a','rog',0),row('d','rog',7)]
  selected=project(unsorted,'rog');require([x['id'] for x in selected]==['a','b','d'],'original projected selection differs')
  rpath='/private/snapshot/alpha';root_alt='/private/snapshot//alpha'
  token_receipt=observe([{'rows':selected,'host':'rog','namespace':rpath,'owner':True}])[0]
  token=token_receipt['token'];other=token_receipt['other_token'];require(len(token)==len(other)==64 and token!=other,'actual original tokens differ')
  token_prefix=token+':';cap_prefix='capture-v1:'+token+':'
  digest=fp_call(selected,'rog',rpath,token_receipt,'projected-original-token')
  changed=copy.deepcopy(selected);changed[0]['launch_state']='changed'
  altered=observe([{'rows':changed,'host':'rog','namespace':rpath,'owner':True}])[0]
  altered_fp=fp_call(changed,'rog',rpath,altered,'changed-snapshot-content')
  require(altered_fp!=digest and altered['token']!=token,'actual changed snapshot token/digest distinction')
  root_variant=observe([{'rows':selected,'host':'rog','namespace':root_alt}])[0]
  require(fp_call(selected,'rog',root_alt,root_variant,'root-lexical-alias-digest')!=digest,'exact namespace string should remain bound')
  base_case={'rows':selected,'root':rpath,'host':'rog','namespace':rpath,'token':token,'request_root':rpath,'request_host':'rog','request_limit':1,'request_cursor':token_prefix+'a','captured':False,'source_invalidated':False,'snapshot_invalidated':False,'expired':False}
  variants={
   'valid-replay-requires-original-validation':{},
   'root-lexical-alias-original-Path-equality':{'request_root':root_alt},
   'wrong-owner-root-before-protocol-missing':{'request_root':'/private/other','request_cursor':cap_prefix+'missing'},
   'wrong-owner-host-before-protocol-missing':{'request_host':'other','request_cursor':cap_prefix+'missing'},
   'different-authentic-token-before-protocol-missing':{'request_cursor':'capture-v1:'+other+':missing'},
   'expiry-before-protocol-missing':{'expired':True,'request_cursor':cap_prefix+'missing'},
   'snapshot-invalidated-before-protocol-missing':{'snapshot_invalidated':True,'request_cursor':cap_prefix+'missing'},
   'captured-source-invalidated-before-protocol-missing':{'captured':True,'source_invalidated':True,'request_cursor':token_prefix+'missing'},
   'strict-source-no-capture-invalidated-fact':{'source_invalidated':True},
   'protocol-before-missing-identity':{'request_cursor':cap_prefix+'missing'},
   'missing-identity':{'request_cursor':token_prefix+'missing'},
   'captured-valid':{'captured':True,'request_cursor':cap_prefix+'a'},
   'captured-wrong-protocol':{'captured':True,'request_cursor':token_prefix+'missing'},
   'old-token-replay-against-changed-snapshot':{'rows':changed,'token':altered['token'],'request_cursor':token_prefix+'a'},
   'new-token-changed-snapshot-needs-validation':{'rows':changed,'token':altered['token'],'request_cursor':altered['token']+':a'},
   'limit-refusal-before-owner':{'request_limit':0,'request_root':'/wrong','request_cursor':'malformed'},
   'cursor-refusal-before-owner':{'request_root':'/wrong','request_cursor':'malformed'},
  }
  for label,v in variants.items():owner_decision({**base_case,**v},label)
  by={x['label']:x for x in owner_rows}
  require(by['root-lexical-alias-original-Path-equality']['root_equal'] and by['root-lexical-alias-original-Path-equality']['result']=='validation_required','original Path alias evidence differs')
  require(by['old-token-replay-against-changed-snapshot']['result']==errors[1] and by['new-token-changed-snapshot-needs-validation']['result']==errors[0],'original replay priority differs')
  # Owner ABI negative controls with actual original fact fixture, no user owner.
  facts=observe([base_case])[0];valid_cursor=cursor(1,token_prefix+'a');g=owner_frame(facts,base_case,valid_cursor)
  for n in range(16):control('owner_prefix','short-output-'+str(n),g,n,0,0xfffffffe)
  for n in range(152):control('owner_prefix','short-input-'+str(n),g[:n],16,0,0xffffffff)
  for off,value in [(0,0),(8,2),(16,2),(24,2),(32,2),(40,2),(48,2),(56,U64),(64,U64),(72,U64),(80,U64),(88,U64),(96,63),(104,U64),(112,63),(120,U64),(128,U64),(136,U64),(144,1),(152,U64),(160,U64)]:control('owner_prefix','field-'+str(off),mutate(g,off,value),16,0,0xffffffff)
  # Actual original token and original-vs-native fingerprint feed the existing
  # four-way fixed-snapshot path; eligible prefix is not pending/lease completion.
  for captured in (False,True):
   for limit in (1,128):
    label=f'fingerprint-cursor-render-{captured}-{limit}'
    case=cases.base(0,captured);case.update(name=label,rows=selected,source_records=len(unsorted),token=token,fingerprint=digest,limit=limit,after=None)
    first=cursor(limit,None);require(first['kind']==0,'native first typed cursor')
    visited=[];pages=[]
    while True:
     original_case={**case,'fingerprint':token_receipt['fingerprint'],'token':token_receipt['token']}
     expected=pageref.invoke(render_rust,[original_case],out,label+'-'+str(len(pages)))[0]
     require(expected['status']=='ok','original digest-bound page refused')
     reply=pager.compare_render(native['render'],native['wire'],case,expected,cases.frame)
     text=bytes.fromhex(reply['text']);wire=bytes.fromhex(reply['wire']);page=json.loads(text)
     require(page['snapshot_sha256']==digest,'native page omitted native-projected digest')
     visited.extend(x['id'] for x in page['jobs']);pages.append({'text':pin(text),'wire':pin(wire),'rows':len(page['jobs'])})
     if not page['has_more']:break
     req={**base_case,'captured':captured,'request_limit':limit,'request_cursor':page['next_cursor']}
     require(owner_decision(req,label+'-next-'+str(len(pages)))['result']=='validation_required','original prefix refused same issued token')
     dec=cursor(limit,page['next_cursor']);case['after']=dec['after']
    require(visited==[x['id'] for x in selected],'actual digest-bound traversal mismatch')
    flow.append({'label':label,'pages':pages,'selected_rows':len(visited),'actual_original_random_token':pin(token.encode()),'actual_fingerprint':digest})
  projp.stdin.close();require(projp.wait(timeout=30)==0,'original projection oracle failed')
 finally:
  if projp.poll() is None:projp.kill();projp.wait()
 require(all(p.read_bytes()==raw for p,raw in own.items()),'native author/test source changed')
 require(auth.derive(r,h,own[here/'fingerprint.pseudo'])==(fp,proof) and owner_author.derive(r,h,own[here/'owner_prefix.pseudo'])==(guard,gproof),'author replay differs')
 report={'schema':'hepta.runtime.private-inventory-snapshot-fingerprint-owner-prefix-v1','runtime':auth.RUNTIME,'core':auth.CORE,'core_custody':custody.finish(),'actual_original_reference':pin((ref/'RECEIPT.json').read_bytes()),'actual_sdk_reference':pin((sdk/'RECEIPT.json').read_bytes()),'images':images,'fingerprint_source_stats':{n:proof[n] for n in ('functions','blocks','operations')},'owner_source_stats':{n:gproof[n] for n in ('functions','blocks','operations')},'counts':{'fingerprint_original_comparisons_selfhost':len(comparisons),'fingerprint_original_comparisons_direct':sum(x['direct'] for x in comparisons),'owner_original_prefix_comparisons':len(owner_rows),'owner_guard_actual_comparisons_each':sum(x['native_guard_invoked'] for x in owner_rows),'fingerprint_abi_controls_each':sum(x['role']=='fingerprint' for x in controls),'owner_abi_controls_each':sum(x['role']=='owner_prefix' for x in controls),'fingerprint_selfhost_calls':native['fingerprint'].calls,'fingerprint_direct_calls':direct['fingerprint'].calls,'owner_selfhost_calls':native['owner_prefix'].calls,'owner_direct_calls':direct['owner_prefix'].calls,'projection_calls':native['projection'].calls,'cursor_calls':native['cursor'].calls,'render_calls':native['render'].calls,'wire_calls':native['wire'].calls,'fingerprint_bound_traversals':len(flow),'fingerprint_bound_pages':sum(len(x['pages']) for x in flow)},'comparisons':comparisons,'owner_comparisons':owner_rows,'abi_controls':controls,'flows':flow,'scope':'selected typed streaming fingerprint; exact original random token and read-only original one observed cache candidate prefix on explicitly supplied liveness/membership facts; root equality and expiry are exact original projected facts, no filesystem proof/pending/lease mutation/ordinary route or installed authority','production_activated':False,'public_registration':False}
 (out/'REPORT.json').write_bytes(enc(report));print(json.dumps(report['counts'],sort_keys=True))
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','reference','renderer-reference','projection-sources','projection-evidence','output'):p.add_argument('--'+n,type=Path,required=True)
 run(p.parse_args())
