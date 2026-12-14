#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pure VM framing, capacity, typed arena and continuation-boundary controls.

This is not native execution or a full RuntimeConfig admission qualifier.
No regular-expression child reply is supplied.
"""
if not __debug__: raise SystemExit('run without -O/-OO')
import argparse,gzip,hashlib,json,struct,sys,time,traceback
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)
WORD=lambda b,p:struct.unpack_from('<Q',b,p)[0]
INVALID=0xffffffff;CAPACITY=0xfffffffe;LIMIT=0xfffffffb;GROW=0xffffffd0;CALL=0xffffffe0
PINS={'json':('generated-v1/json.hepta','a78964aa97e7e8daf655014dc271d22c1fa9a4d863587ccb95fb001bc0bc5cc1'),'host':('generated-v1/host_prefix.hepta','cdd6bd52eeb635c84041aa494e3e48a8f944a5182c9ec45fe48a942c662aa742'),'projection':('projection-v1/projection.hepta','e4d1150f273eff7a5f485b041e5d84584070e8559b0e7bda7fcf30bbf273b56d'),'legacy':('baseline/config_json_span_rea.hepta','ace597420cd04be87ae0a7a933c020bc1bca06938cfd560662057c1e0794a530')}
HEPTA={'hepta/hia_agent_assembly.py':'2abf20d39bad748500a1a0fab462761c9cd099c1','hepta/hia_program_runtime.py':'54a54bc2268877202063c9a063c7ede7f116dba7','tests/hia_independent_vm.py':'8126216d641c630f984794505d1eeb30bafd44c8'}
def require(ok,message):
 if not ok:raise ValueError(message)
def altered(raw,at,value):
 b=bytearray(raw);b[at:at+8]=PACK(value);return bytes(b)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['hepta','source','cases','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 source={n:(a.source/path).read_bytes() for n,(path,_) in PINS.items()}
 for n,(_,sha) in PINS.items():require(PIN(source[n])['sha256']==sha,'source changed '+n)
 tools={}
 for path,pin in HEPTA.items():
  raw=(a.hepta/path).read_bytes();require(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==pin,'VM dependency differs '+path);tools[path]=PIN(raw)
 cases_raw=a.cases.read_bytes();cases={c['label']:c for c in json.loads(cases_raw)}
 sys.path.insert(0,str(a.hepta.resolve()))
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_runtime import _Owner,_View
 from tests.hia_independent_vm import IndependentMachine
 programs={n:assemble_program(raw) for n,raw in source.items()}
 log=(a.output/'observations.jsonl').open('x');rawlog=gzip.open(a.output/'full-buffers.bin.gz','xb',compresslevel=1)
 calls=[];checks=[];offset=0
 report=dict(schema='hepta.runtime.current-config-host.boundaries.vm.v1',status='RUNNING',source={n:PIN(raw) for n,raw in source.items()},hepta_inputs=tools,qualifier=PIN(Path(__file__).read_bytes()),cases_input=PIN(cases_raw),HIA_native_executed=False,regex_child_executed=False,default_route_enabled=False,whole_runtime_qualified=False,step_limit=8000000,heap_limit=8388608,call_limit=128)
 def check(label,ok,**details):
  checks.append(dict(label=label,passed=bool(ok),**details))
 def invoke(label,kind,wire,out=None,work=None):
  nonlocal offset
  if out is None:out=bytearray([0xa5])*1048576
  if work is None:work=bytearray(524288)
  bo,bw=bytes(out),bytes(work);owners=[_Owner(1,bytearray(wire)),_Owner(2,out),_Owner(3,work)]
  vm=IndependentMachine(programs[kind],8000000,8388608,None,128);t=time.monotonic()
  code=vm.invoke(vm.functions['f0'],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
  require(bytes(owners[0].data)==wire,'readonly input differs')
  record=b'HRCCVM01'+PACK(len(calls)+1,code,len(wire),len(out),len(work))+wire+bo+bw+out+work
  rawlog.write(record);row=dict(label=label,kind=kind,code=code,steps=vm.steps,seconds=time.monotonic()-t,input=PIN(wire),before_output=PIN(bo),before_workspace=PIN(bw),output=PIN(out),workspace=PIN(work),raw_offset=offset,raw_bytes=len(record),raw_sha256=PIN(record)['sha256'],readonly_input_unchanged=True)
  offset+=len(record);calls.append(row);log.write(json.dumps(row,sort_keys=True)+'\n');log.flush()
  if code<0xffff0000:check(label+'/tail',code<=len(out) and bytes(out[code:])==bo[code:])
  return code,out,work,bo,bw
 def request(label,op=2):
  c=cases[label];d=c['default_state_dir'].encode();s=c['payload'].encode();return b'HRCCJ001'+PACK(op,100,len(d),len(s))+d+s
 def arena(label):
  code,out,_,_,_=invoke('arena/'+label,'json',request(label));require(code<0xffff0000,'seed parse failed '+label);return bytes(out[:code])
 def frame(kind,ar):return (b'HRCFHP01' if kind=='host' else b'HRCFWP01')+PACK(1,len(ar))+ar
 try:
  seed=arena('profile-base');jsonwire=request('profile-base');frames={'json':jsonwire,'host':frame('host',seed),'projection':frame('projection',seed)}
  pc,po,_,_,_=invoke('projection/base','projection',frames['projection']);require(pc<0xffff0000,'base projection refused');expected=bytes(po[:pc])
  hc,ho,_,_,_=invoke('host/base','host',frames['host']);check('host/base-status',hc==32 and ho[:8]==b'HRCFHR01' and WORD(ho,8)==0 and WORD(ho,16)==0)
  for kind,minimum in [('json',40),('host',152),('projection',152)]:
   wire=frames[kind]
   for size in (0,7,minimum-1):
    c,o,w,bo,bw=invoke(kind+'/short-'+str(size),kind,wire[:size],work=bytearray([0x5a])*524288)
    check(kind+'/short-'+str(size),c==INVALID and o==bo and w==bw)
   c,o,w,bo,bw=invoke(kind+'/wrong-magic',kind,b'INVALID!'+wire[8:],work=bytearray([0x5a])*524288)
   check(kind+'/wrong-magic',c==INVALID and o==bo and w==bw)
   for op in ((0,3,2**64-1) if kind=='json' else (0,2,3,2**64-1)):
    c,o,w,bo,bw=invoke(kind+'/invalid-op-'+str(op),kind,altered(wire,8,op))
    check(kind+'/invalid-op-'+str(op),c==INVALID and o==bo)
   for delta in (-1,1):
    at=32 if kind=='json' else 16
    c,o,w,bo,bw=invoke(kind+'/extent-'+str(delta),kind,altered(wire,at,WORD(wire,at)+delta),work=bytearray([0x5a])*524288)
    check(kind+'/extent-'+str(delta),c==INVALID and o==bo and w==bw)
  for kind in ('json','projection'):
   c,o,w,bo,bw=invoke(kind+'/output-31',kind,frames[kind],out=bytearray([0xa5])*31,work=bytearray([0x5a])*524288)
   check(kind+'/output-31',c==CAPACITY and o==bo and w==bw)
  for kind,magic in [('json',b'HRCFGJ01'),('host',b'HRCFGV01')]:
   c,o,w,bo,bw=invoke(kind+'/old-protocol',kind,magic+frames[kind][8:])
   check(kind+'/old-protocol',c==INVALID and o==bo and w==bw)
  for kind,at,value in [(k,32,len(seed)+1) for k in ('host','projection')]+[(k,48,101) for k in ('host','projection')]+[(k,56,1) for k in ('host','projection')]+[(k,40,129) for k in ('host','projection')]+[(k,40,len(seed)+64) for k in ('host','projection')]:
   label=kind+'/arena-field-'+str(at)+'-'+str(value);c,o,w,bo,bw=invoke(label,kind,altered(frames[kind],at,value))
   check(label,c==INVALID and o==bo)
  for kind in ('host','projection'):
   wire=frames[kind];c,o,w,bo,bw=invoke(kind+'/arena-magic',kind,wire[:24]+b'BADARENA'+wire[32:])
   check(kind+'/arena-magic',c==INVALID and o==bo)
  c,o,w,bo,bw=invoke('projection/workspace-below-minimum','projection',frames['projection'],work=bytearray([0x5a])*524287)
  check('projection/workspace-below-minimum',c==CAPACITY and o==bo and w==bw)
  for size,code in ((262144,INVALID),(262145,LIMIT)):
   expanded=seed+b'\0'*(size-len(seed));c,o,w,bo,bw=invoke('projection/arena-size-'+str(size),'projection',frame('projection',expanded))
   check('projection/arena-size-'+str(size),c==code and o==bo)
  c,o,w,bo,bw=invoke('projection/output-one-short','projection',frames['projection'],out=bytearray([0xa5])*(pc-1),work=bytearray([0x5a])*524288)
  check('projection/output-one-short',c==CAPACITY and o==bo)
  c,o,w,bo,bw=invoke('projection/output-exact-after-short','projection',frames['projection'],out=bytearray([0xa5])*pc,work=w)
  check('projection/output-exact-after-short',c==pc and o==expected)
  c,o,w,bo,bw=invoke('projection/nonzero-workspace','projection',frames['projection'],work=bytearray([0x5a])*524288)
  check('projection/nonzero-workspace',c==pc and bytes(o[:c])==expected)
  for kind,size,required in [('json',65535,65536),('host',262143,262144)]:
   c,o,w,bo,bw=invoke(kind+'/workspace-growth',kind,frames[kind],work=bytearray([0x5a])*size)
   check(kind+'/workspace-growth',c==GROW and o[:8]==b'HGRWS002' and WORD(o,8)==1 and WORD(o,16)==required and o[32:]==bo[32:] and w==bw)
  c,o,w,bo,bw=invoke('json/output-growth','json',jsonwire,out=bytearray([0xa5])*32)
  check('json/output-growth',c==GROW and o[:8]==b'HGRWS002' and WORD(o,8)==2 and WORD(o,16)==len(seed))
  c,o,w,bo,bw=invoke('json/output-grown-resume','json',jsonwire,out=bytearray([0xa5])*len(seed),work=w)
  check('json/output-grown-resume',c==len(seed) and bytes(o)==seed)
  reused_out=bytearray([0xa5])*1048576;reused_work=bytearray([0x5a])*524288
  for label in ('profile-base','base-defaults','worker23-all','known-host-duplicate','profile-base'):
   c,o,w,bo,bw=invoke('json/reuse/'+label,'json',request(label),out=reused_out,work=reused_work)
   check('json/reuse/'+label,c==INVALID if label=='known-host-duplicate' else c<0xffff0000)
   if c<0xffff0000:
    fresh,fo,_,_,_=invoke('json/fresh/'+label,'json',request(label))
    check('json/reuse-equals-fresh/'+label,c==fresh and o[:c]==fo[:fresh])
  projected_out=bytearray([0xa5])*1048576;projected_work=bytearray([0x5a])*524288
  for label in ('profile-base','base-defaults','worker23-all','profile-base'):
   ar=arena(label);wire=frame('projection',ar)
   c,o,w,bo,bw=invoke('projection/reuse/'+label,'projection',wire,out=projected_out,work=projected_work)
   fresh,fo,_,_,_=invoke('projection/fresh/'+label,'projection',wire)
   check('projection/reuse-equals-fresh/'+label,c==fresh and c<0xffff0000 and o[:c]==fo[:fresh])
  legacy=request('worker23-string-selfhost_compiler_manifest');legacy=b'HRCFGJ01'+legacy[8:]
  c,_,_,_,_=invoke('legacy/reject-current-field','legacy',legacy);check('legacy/reject-current-field',c==INVALID)
  c,_,_,_,_=invoke('current/accept-current-field','json',request('worker23-string-selfhost_compiler_manifest'));check('current/accept-current-field',c<0xffff0000)
  regex_arena=arena('regex-0');wire=frame('host',regex_arena)
  c,o,w,bo,bw=invoke('host/regex-first-suspension','host',wire)
  check('host/regex-first-suspension',c==CALL and w[-256:-248]==b'HIACAL01')
  saved=bytes(w)
  c,o,w,bo,bw=invoke('host/regex-no-reply-rejected','host',wire,work=bytearray(saved))
  check('host/regex-no-reply-rejected',c==INVALID and o==bo and w==bw)
  wrong=bytearray(saved);wrong[-256:-248]=b'HIAACK01';struct.pack_into('<Q',wrong,len(wrong)-248,WORD(wrong,len(wrong)-248)+1)
  c,o,w,bo,bw=invoke('host/regex-wrong-ack-sequence','host',wire,work=wrong)
  check('host/regex-wrong-ack-sequence',c==INVALID and o==bo and w==bw)
  report.update(status='PASS' if all(c['passed'] for c in checks) else 'FAIL',calls_count=len(calls),checks_count=len(checks),checks=checks,failed_checks=[c for c in checks if not c['passed']],source_inputs_unchanged=all((a.source/path).read_bytes()==source[n] for n,(path,_) in PINS.items()),cases_input_unchanged=a.cases.read_bytes()==cases_raw,max_steps=max(c['steps'] for c in calls))
 except BaseException as e:
  report.update(status='FAIL',error=repr(e),traceback=traceback.format_exc(),calls_count=len(calls),checks=checks,failed_checks=[c for c in checks if not c['passed']]);raise
 finally:
  log.close();rawlog.close();report['seconds']=time.monotonic()-start;report['artifacts']={f.name:PIN(f.read_bytes()) for f in a.output.iterdir() if f.is_file()};(a.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items() if k not in ('checks','artifacts')},sort_keys=True),flush=True)
 require(report['status']=='PASS','boundary mismatch retained')
if __name__=='__main__':main()
