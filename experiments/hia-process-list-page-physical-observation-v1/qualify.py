#!/usr/bin/env python3
"""Execute native descriptor and prior exact native projection/page chain on physical fixture."""
import argparse,ctypes,hashlib,json,os,struct,subprocess,sys,types
from pathlib import Path
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(path,name):
 m=types.ModuleType(name);m.__file__=str(path);exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),m.__dict__);return m
def call(n,raw,outcap,workcap):
 src=ctypes.create_string_buffer(b'X'*16+raw+b'Y'*16);dst=ctypes.create_string_buffer(b'A'*16+b'\xa5'*outcap+b'B'*16);w=ctypes.create_string_buffer(b'C'*16+b'\xa6'*workcap+b'D'*16);before=(src.raw,dst.raw,w.raw)
 ret=n.fn(ctypes.addressof(src)+16,len(raw),ctypes.addressof(dst)+16,outcap,ctypes.addressof(w)+16,workcap)
 assert src.raw==before[0] and dst.raw[:16]==before[1][:16] and dst.raw[16+outcap:]==before[1][16+outcap:] and w.raw[:16]==before[2][:16] and w.raw[16+workcap:]==before[2][16+workcap:]
 if ret>=0xfffffff9:assert dst.raw==before[1] and w.raw==before[2];return ret,b''
 assert ret==32 and dst.raw[48:]==before[1][48:] and w.raw[16+1184:]==before[2][16+1184:]
 return ret,dst.raw[16:48]
def main():
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','reference','physical','projection-sources','projection-evidence','fingerprint-sources','fingerprint-evidence','sdk','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();h=a.hepta.resolve();out=a.output.resolve();out.mkdir(mode=0o700)
 ref=a.reference.resolve();fixture=a.physical.resolve();prior=a.projection_evidence.resolve();ps=a.projection_sources.resolve();fe=a.fingerprint_evidence.resolve();sdk=a.sdk.resolve()
 here=Path(__file__).resolve().parent;auth=mod(here/'author.py','descriptor_author');src,proof=auth.derive(r,h,(here/'descriptor.pseudo').read_bytes());assert src==(here/'descriptor.hepta').read_bytes()
 pmod=mod(ps/'qualify.py','projection');fpmod=mod(a.fingerprint_sources.resolve()/'qualify.py','fingerprint')
 assert pin((prior/'B2.image.bin').read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2'] and (prior/'B1.image.bin').read_bytes()==(prior/'B2.image.bin').read_bytes()
 sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'descriptor',prior/'B2.image.bin',src);native=pmod.Native.flat(image.read_bytes())
 checked=assemble_program(src);machine=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));dp=out/'descriptor-direct.so';rec=compile_program_machine(machine,program=checked,output=dp,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]];direct=pmod.Native.direct(dp)
 receipt=json.loads((ref/'RECEIPT.json').read_text());exe=ref/'reference-rust';assert pin(exe.read_bytes())==receipt['binary'] and receipt['original_lock_identities']
 desc=out/'fs';desc.mkdir(mode=0o700);raw=subprocess.check_output([str(exe),str(desc)],timeout=15);(out/'descriptor-raw-private.tsv').write_bytes(raw)
 counts={};cases=[]
 for line in raw.decode().splitlines():
  label,status,frame,digest=line.split('\t');status=int(status);frame=bytes.fromhex(frame);digest=bytes.fromhex(digest)
  want=(status,b'') if status else (32,digest)
  for n in (native,direct):assert call(n,frame,45,1195)==want,(label,want,call(n,frame,45,1195))
  counts[label]=status;cases.append((label,frame))
 assert counts['stable']==0 and counts['write-during']==0xfffffffa and counts['truncate-during']==0xfffffffa and all(counts[x]==0xfffffff9 for x in ('replace-named','symlink-named','fifo-named','hardlink-named'))
 assert all(counts[x]==0xfffffffb for x in ('mode','hardlink','empty','large','fifo','directory'))
 good=cases[0][1];controls=[]
 for n in range(32):controls.append((good,n,1184,0xfffffffe))
 for n in range(240):controls.append((good[:n],32,1184,0xffffffff))
 for n in (0,1,32,1024,1183):controls.append((good,32,n,0xfffffffc))
 for i,v in [(0,0),(8,1<<63)]:
  x=bytearray(good);struct.pack_into('<Q',x,i,v);controls.append((bytes(x),32,1184,0xffffffff))
 for f,o,w,status in controls:
  for n in (native,direct):assert call(n,f,o,w)==(status,b'')
 # Actual physical row originals from fresh complete original owner fixture.
 originals=[json.loads(x.read_text()) for x in (fixture/'state/jobs').glob('*.json')]
 attrs=('created_unix_ms','execution_mode','host','id','launch_state')
 rows=[{k:x[k] for k in attrs} for x in originals]
 old=json.loads((fe/'REPORT.json').read_text());assert old['runtime']==auth.RUNTIME and old['core']==auth.CORE
 def load_image(role):
  raw=(fe/(role+'.image.bin')).read_bytes();assert pin(raw)==old['images'][role]['image'];return raw
 projection=pmod.Native.flat(load_image('projection'));fingerprint=pmod.Native.flat(load_image('fingerprint'));owner=pmod.Native.flat(load_image('owner_prefix'))
 f=pmod.frame([(x['id'],x['host'],x['created_unix_ms']) for x in rows],'main')
 ret,body=projection.call(f,99,64,48);assert ret==48 and struct.unpack('<2Q',body[8:24])==(0,3)
 selected=[rows[i] for i in struct.unpack('<3Q',body[24:])];assert [x['id'] for x in selected]==['job-a','job-m','job-z']
 fr=fpmod.fp_frame(selected,'main',str(fixture/'state'));c,b=fingerprint.call(fr,77,1195,1184);assert c==64;digest=b.decode()
 base=r/'hia/authoring/public_process_list_page_render_v1';companion=r/'hia/authoring/public_process_list_page_v1'
 pager=mod(base/'qualify.py','pager');casegen=mod(base/'cases.py','cases');pageref=mod(base/'reference.py','ref');cursorref=mod(companion/'qualify.py','cursor')
 render=pager.Native(load_image('render'));wire=pager.Native(load_image('wire'));cursor=pager.Native(load_image('cursor'))
 actual=json.loads((fixture/'raw-private.json').read_text());actual_sum=json.loads((fixture/'summary.json').read_text())
 assert actual_sum['binary_sha256']=='64bb465b7f6cb27b9f888efe994916a8ec2fdc9e16020cc0c8d1e789c969ca08' and len(actual)==actual_sum['actual_calls']
 def tri(x):return [x[k] for k in ('started_unix_ms','completed_unix_ms','elapsed_ms')]
 token=None;after=None;pages=[]
 for x in actual:
  label=x['label'];result=x['result']
  if label not in ('first','first-poll','second','second-poll','third','third-poll') or result.get('validation_pending') or 'error' in result:continue
  if result['next_cursor']:
   t=result['next_cursor'].split(':')[1]
   if token is None:token=t
   else:assert t==token
  assert token and result['snapshot_sha256']==digest
  # Decode actual issued page cursor and evaluate original same-owner prefix component.
  req=casegen.base(0,True)
  cap=result['membership_capture'];lease=result['lease']
  req.update(name=label,rows=selected,source_records=result['source_records'],token=token,fingerprint=digest,limit=1,after=after,observation=tri(result['snapshot_observation']),content=tri(result['content_observation']),capture=tri(cap)+[cap['publication_gate_wait_ms'],cap['publication_gate_held_ms']],validation=tri(result['source_validation']),lease=[lease['anchor_unix_ms'],lease['remaining_ms'],lease['renewals'],lease['ttl_seconds']],lease_projected=True,lease_json=lease)
  expected=pageref.invoke(sdk/'reference-rust',[req],out,'page-'+str(len(pages)))[0]
  assert expected['status']=='ok'
  reply=pager.compare_render(render,wire,req,expected,casegen.frame)
  text=bytes.fromhex(reply['text']);wire_bytes=bytes.fromhex(reply['wire'])
  sdk_value=json.loads(wire_bytes);assert text==x['wire']['content'][0]['text'].encode() and set(sdk_value)==set(x['wire'])|{'resultType'} and {k:v for k,v in sdk_value.items() if k!='resultType'}==x['wire']
  pages.append({'label':label,'actual_text':pin(text),'native_wire':pin(wire_bytes),'actual_transport_result_equal_after_sdk_internal_resultType_projection':True})
  if result['next_cursor']:
   rawc=cursorref.frame({'limit':1,'cursor':result['next_cursor']});code,body=cursor.call(rawc,80);assert code==80
   words=struct.unpack('<10Q',body);assert words[1]==0 and words[2]==2
   after=rawc[words[5]:words[5]+words[6]].decode()
   decoded={'after':after,'token':rawc[words[3]:words[3]+words[4]].decode(),'captured':True}
   frame=fpmod.owner_frame({'root_equal':True,'expired':False},{'rows':selected,'host':'main','request_host':'main','token':token,'captured':True},decoded)
   status,b=owner.call(frame,27,7,0);assert status==16 and b==b'PJOCR001'+bytes(8)
 assert len(pages)==3
 raw_report={'schema':'hepta.runtime.private-inventory-physical-observation.v1','runtime_source':auth.RUNTIME,'actual_runtime_binary_source':'cf779f4dc0e862adcce853f3e94778cc71d6a454','core':auth.CORE,'actual_owner':actual_sum,'actual_owner_private_receipt':pin((fixture/'raw-private.json').read_bytes()),'rust_descriptor':pin((ref/'RECEIPT.json').read_bytes()),'descriptor_private_receipt':pin(raw),'descriptor_source':proof['source'],'descriptor_stats':{k:proof[k] for k in ('functions','blocks','operations')},'selfhost':pin(image.read_bytes()),'direct':pin(dp.read_bytes()),'descriptor_cases':counts,'descriptor_abi_controls_each':len(controls),'page_replay':pages,'actual_physical_source_rows':len(rows),'actual_full_pages':len(pages),'scope':'original actual read-only physical owner and native projected metadata + original bytes page replay; no native filesystem/lease owner or production registration','production_activated':False,'public_registration':False}
 (out/'REPORT.json').write_text(json.dumps(raw_report,sort_keys=True,indent=2)+'\n');print(json.dumps({'descriptor_cases':counts,'abi_controls_each':len(controls),'actual_full_pages':len(pages)}))
if __name__=='__main__':main()
