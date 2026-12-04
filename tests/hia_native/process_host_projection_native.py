#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete installed Host projections with unchanged f398 HostConfig Serialize."""
from pathlib import Path
import argparse,contextlib,copy,ctypes,hashlib,importlib.util,json,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule,NativeRejected
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda b,at:struct.unpack_from("<Q",b,at)[0]
def module(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def compact(v):return json.dumps(v,ensure_ascii=False,separators=(",",":")).encode()
def frame(arena,opaque,kind):return (b"HCFHPQ01" if kind==1 else b"HCFHPQ02")+PACK(opaque,len(arena))+arena
def host_nodes(arena):
 root=WORD(arena,16);fields=WORD(arena,root+16);entry=WORD(arena,fields+144);rows=[]
 while entry:
  assert WORD(arena,entry)==101 and WORD(arena,entry+24)==20
  ko,ks=WORD(arena,entry+48),WORD(arena,entry+56)
  rows.append((arena[ko:ko+ks].decode(),entry,WORD(arena,entry+16)))
  entry=WORD(arena,entry+8)
 return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["build","config-build","retained-source","retained-build","oracle","oracle-proof","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic();counts={};failures=[];calls=0
 def count(key,n=1):counts[key]=counts.get(key,0)+n
 build=json.loads(a.build.read_bytes());cfg=json.loads(a.config_build.read_bytes())
 assert build["status"]==cfg["status"]=="PASS"
 pm=Path(build["manifest"]);jm=Path(cfg["members"]["json"]["manifest"])
 assert SHA(pm.read_bytes())==build["manifest_sha256"]
 proof=json.loads(a.oracle_proof.read_bytes());assert proof["status"]=="PASS"
 assert proof["current_config_source"]==dict(bytes=29552,sha256="229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc")
 paths=[Path(__file__),a.build,a.config_build,a.retained_build,a.oracle,a.oracle_proof,ROOT/"authoring/process_owner/author_host_projection.py",ROOT/"authoring/process_owner/host_projection.pseudo",ROOT/"native/process_host_projection.hepta",ROOT/"native/process_config_identity.hepta",ROOT/"native/process_config_json.hepta",ROOT/"tests/hia_native/process_config_cases.py",a.retained_source/"tests/hia_native/config_typed_cases.py"]
 before={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes())) for p in paths}
 rust=subprocess.Popen([str(a.oracle)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=(a.output/"oracle-stderr.txt").open("xb"),text=True,bufsize=1)
 def observe(kind,raw):
  rust.stdin.write(json.dumps(dict(type=kind,json=raw),ensure_ascii=False)+"\n");rust.stdin.flush();line=rust.stdout.readline();assert line,"original observer terminated";return json.loads(line)
 def jsonwire(raw):
  data=raw.encode();default=b"/default-state";return b"HRCFGJ01"+PACK(2,100,len(default),len(data))+default+data
 observations=(a.output/"observations.jsonl").open("x")
 try:
  with contextlib.ExitStack() as stack:
   projection=stack.enter_context(NativeModule(pm,manifest_sha256=SHA(pm.read_bytes())))
   parser=stack.enter_context(NativeModule(jm,manifest_sha256=SHA(jm.read_bytes())))
   json_session=stack.enter_context(parser.session(output_capacity=128<<20,workspace_capacity=256<<20))
   project=stack.enter_context(projection.session(output_capacity=128<<20,workspace_capacity=128<<20))
   current=module("_complete_host_current_cases",ROOT/"tests/hia_native/process_config_cases.py")
   retained=module("_complete_host_retained_cases",a.retained_source/"tests/hia_native/config_typed_cases.py")
   old=retained.cases();assert len(old)==6491 and SHA(b"".join(w.hex().encode()+b"\n" for _,w in old))=="87a619c1f79f22d4e8f5074856d0e49ed4fd475bf2809deb91e79d492f65b7c1"
   rows=[("current/"+n,k,raw) for n,k,raw in current.cases() if k in [100,101]];raw_frontier=[]
   for ordinal,(name,request) in enumerate(old):
    if WORD(request,16)!=101 or WORD(request,8)!=1:continue
    raw=request[40+WORD(request,24):].lstrip()
    if raw.startswith(b"{") and b"native_jobs" not in raw:
     try:text=raw.decode()
     except UnicodeDecodeError:raw_frontier.append((ordinal,name,request));continue
     rows.append(("retained/"+str(ordinal)+"/"+name,101,text))
   prior_build=json.loads(a.retained_build.read_bytes());prior_row=next(v for v in prior_build["members"] if v["name"]=="config-json")
   prior_module=stack.enter_context(NativeModule(Path(prior_row["manifest"]),manifest_sha256=prior_row["manifest_sha256"]))
   prior_session=stack.enter_context(prior_module.session(output_capacity=1<<20,workspace_capacity=256<<20))
   def raw_capture(session,request):
    try:return (0,session(request))
    except NativeRejected as error:return (error.code,b"")
   for ordinal,name,request in raw_frontier:
    previous=raw_capture(prior_session,request);actual=raw_capture(json_session,request)
    assert previous==actual,("whole retained byte-domain comparison",ordinal,previous,actual)
    if previous[0]==0:
     rows.append(("retained-byte-value/"+str(ordinal),101,previous[1].decode()))
    count("retained_raw_utf8_frontier")
    observations.write(json.dumps(dict(index=ordinal,name=name,domain="whole retained raw UTF8 byte input",input_sha256=SHA(request),prior_return=previous[0],current_return=actual[0],result_sha256=SHA(actual[1]),status="PASS"))+"\n")
   all_fields={"native_jobs":current.jobs(),"checkpoint_binary":"/helpers/checkpoint","checkpoint_binary_sha256":"a"*64,"execution_mode":"operator","ssh_target":"original-alias","platform":"linux","remote_state_dir":"/remote/中🙂","allow_execute":True,"allow_pty":True,"allow_write":True,"allow_job_network":True,"allow_detached_fallback":True,"allowed_cwd_prefixes":["/cwd","/cwd/中"],"allowed_read_path_prefixes":["/read"],"allowed_write_path_prefixes":["/write"],"protected_path_prefixes":["/protected","/秘密"],"protected_argument_substrings":["--protected","☃"],"denied_executables":["/bin/no"],"allowed_dangerous_executables":["/bin/yes"],"privileged_actions":{"z":{"executable":"/usr/bin/true","fixed_args":["z"],"timeout_seconds":37,"allow_extra_args":True,"extra_arg_patterns":["\\p{Greek}+","[a-z]+"]},"a":{"executable":"/bin/echo","fixed_args":["first","中🙂"]}}}
   for native in [None,False,True]:
    for platform in ["linux","macos"]:
     h=copy.deepcopy(all_fields);h["platform"]=platform
     if native is None:del h["native_jobs"]
     elif native is False:h["native_jobs"]=None
     rows.append(("complete-all20/"+str(native)+"/"+platform,101,compact(h).decode()))
   h=copy.deepcopy(all_fields);h["protected_argument_substrings"]=["x"*(9<<20)+"中🙂"]
   rows.append(("wide-protected-value-over-8MiB",101,compact(h).decode()))
   h=copy.deepcopy(all_fields);h["privileged_actions"]["z"]["fixed_args"]=["x"*(9<<20)]
   rows.append(("wide-action-value-over-8MiB",101,compact(h).decode()))
   rows.append(("empty-host-map",100,'{"state_dir":"/state","hosts":{}}'))
   base_request=base_expected=base_arena=None;base_nodes=None
   for ordinal,(name,kind,raw) in enumerate(rows):
    result=observe(kind,raw);record=dict(index=ordinal,name=name,type=kind,source_bytes=len(raw.encode()),source_sha256=SHA(raw.encode()))
    source=raw if kind==100 else '{"state_dir":"/state","hosts":{"selected":'+raw+'}}'
    try:
     if not result["typed_ok"]:
      try:json_session(jsonwire(source));raise AssertionError("native typed parser accepted original refusal")
      except NativeRejected as err:assert err.code==0xffffffff
      record["domain"]="original typed refusal";count("retained_typed_refusals")
     else:
      arena=json_session(jsonwire(source));calls+=1
      assert arena[:8]==b"HRCFGA01" and WORD(arena,8)==len(arena) and WORD(arena,24)==100
      nodes=host_nodes(arena)
      originals=json.loads(result["serialized"])["hosts"] if kind==100 else {"selected":json.loads(result["serialized"])}
      assert [v[0] for v in nodes]==sorted(originals)
      chosen=nodes if len(nodes)<=16 else [nodes[i] for i in sorted(set([0,1,len(nodes)//2,len(nodes)-1]))]
      values=[]
      for host_name,node,fields in chosen:
       expected=(observe(101,compact(originals[host_name]).decode())["serialized"] if kind==100 else result["serialized"]).encode()
       if name.startswith("wide-"):assert len(expected)>8<<20,(name,"actual known field serialization must cross 8MiB")
       assert set(json.loads(expected))==set(all_fields)-({"native_jobs"} if originals[host_name].get("native_jobs") is None else set())
       for selector,opaque in [(1,fields),(2,node)]:
        request=frame(arena,opaque,selector);header=project(request);calls+=1
        assert header==b"HCFHPR01"+PACK(0,len(expected),opaque,node,selector,0,0),(name,selector,"whole header",header.hex())
        actual=ctypes.string_at(ctypes.addressof(project._output)+64,len(expected))
        assert actual==expected,(name,selector,"complete original HostConfig Serialize",actual[:200],expected[:200])
        values.append(dict(host=host_name,selector_kind=selector,opaque=opaque,node=node,json_bytes=len(expected),json_sha256=SHA(actual)))
        count("complete_host_serializations")
        if name=="current/legacy-absent" and selector==2:
         base_request,base_expected,base_arena,base_nodes=request,expected,arena,nodes
       count("hosts_compared")
      if not nodes:
       code,out,work=projection.invoke_raw(frame(arena,128,2),output_capacity=128,workspace_capacity=32768+len(arena),output_fill=0xc7,workspace_fill=0xd1);calls+=1
       assert code==0xffffffff and out==b"\xc7"*128
       count("empty_map_refusals")
      record.update(arena_bytes=len(arena),arena_sha256=SHA(arena),host_count=len(nodes),compared=values)
      count("complete_typed_configurations")
     record["status"]="PASS"
    except Exception as err:record.update(status="FAIL",error=repr(err));failures.append(record)
    observations.write(json.dumps(record,ensure_ascii=False,sort_keys=True)+"\n")
   assert base_request and not failures,("case failures",failures[:2])
   need_w=32768+len(base_arena);need_o=64+len(base_expected);node=base_nodes[0][1];fields=base_nodes[0][2]
   controls=[]
   for oc in [0,1,31,32,63,64,need_o-1,need_o,need_o+1]:
    for wc in [0,1,32767,need_w-1,need_w,need_w+19]:
     code,out,work=projection.invoke_raw(base_request,output_capacity=oc,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1);calls+=1
     expected=bytearray(b"\xc7"*oc)
     if wc<need_w:
      want=0xfffffffe if oc<32 else 0xffffffd0
      if oc>=32:expected[:32]=b"HGRWS002"+PACK(1,need_w,0)
      assert work==b"\xd1"*wc
     elif oc<need_o:
      want=0xfffffffe if oc<32 else 0xffffffd0
      if oc>=32:expected[:32]=b"HGRWS002"+PACK(2,need_o,0)
     else:
      want=64;expected[:need_o]=b"HCFHPR01"+PACK(0,len(base_expected),node,node,2,0,0)+base_expected
     assert code==want and out==expected,(oc,wc,code,want)
     assert work[need_w:]==b"\xd1"*max(0,wc-need_w)
     controls.append(dict(output_capacity=oc,workspace_capacity=wc,raw_return=code,whole_output_sha256=SHA(out),whole_workspace_sha256=SHA(work)))
   malformed=[("empty",b""),("short-header",base_request[:23]),("short-arena",base_request[:-1]),("trailing",base_request+b"\0"),
    ("field-as-node",frame(base_arena,fields,2)),("node-as-field",frame(base_arena,node,1)),("unknown-node",frame(base_arena,127,2)),("zero-node",frame(base_arena,0,2))]
   def change(name,at,value):
    raw=bytearray(base_request);struct.pack_into("<Q",raw,at,value);malformed.append((name,bytes(raw)))
   for at,value in [(0,0),(16,0),(24,0),(32,len(base_arena)+1),(40,0),(48,101)]:
    change("header-"+str(at),at,value)
   for at in range(56,152,8):change("reserved-"+str(at),at,1)
   for at in [0,8,16,24,48,56]:change("host-node-"+str(at),24+node+at,(1<<64)-1)
   for name,raw in malformed:
    code,out,work=projection.invoke_raw(raw,output_capacity=need_o+32,workspace_capacity=need_w+32,output_fill=0xc7,workspace_fill=0xd1);calls+=1
    assert code==0xffffffff and out==b"\xc7"*(need_o+32),(name,code,out[:64].hex())
    controls.append(dict(name=name,raw_return=code,whole_output_sha256=SHA(out),whole_workspace_sha256=SHA(work)))
   # The retained complete validator admits the unused struct value words.
   # Compare against the qualified whole identity owner before projecting Host.
   im=Path(cfg["members"]["identity"]["manifest"])
   identity=stack.enter_context(NativeModule(im,manifest_sha256=SHA(im.read_bytes())))
   root_value=identity.invoke(b"HRCFGI01"+PACK(2,len(base_arena))+base_arena,output_capacity=1<<20,workspace_capacity=1<<20)
   for field_at in [32,40]:
    arena=bytearray(base_arena);struct.pack_into("<Q",arena,node+field_at,(1<<64)-1)
    prior_value=identity.invoke(b"HRCFGI01"+PACK(2,len(arena))+arena,output_capacity=1<<20,workspace_capacity=1<<20)
    assert prior_value==root_value
    header=project(frame(bytes(arena),node,2));calls+=1
    assert header==b"HCFHPR01"+PACK(0,len(base_expected),node,node,2,0,0)
    assert ctypes.string_at(ctypes.addressof(project._output)+64,len(base_expected))==base_expected
    controls.append(dict(name="retained-unused-struct-word-"+str(field_at),original_whole_serialization_sha256=SHA(prior_value),raw_return=64))
   # A byte-valued normalized state_dir does not alter an unrelated complete Host.
   changed=bytearray(base_arena);root=WORD(changed,16);ft=WORD(changed,root+16);path=WORD(changed,ft+32);struct.pack_into("<Q",changed,ft,7);changed[path]=255
   header=project(frame(bytes(changed),node,2));calls+=1
   assert header==b"HCFHPR01"+PACK(0,len(base_expected),node,node,2,0,0)
   assert ctypes.string_at(ctypes.addressof(project._output)+64,len(base_expected))==base_expected
   count("unrelated_non_utf8_state_path")
   count("whole_buffer_and_malformed_controls",len(controls))
   (a.output/"controls.json").write_text(json.dumps(controls,indent=2,sort_keys=True)+"\n")
  rust.stdin.close();assert rust.wait(timeout=30)==0
  observations.close()
  assert {str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes())) for p in paths}==before
  report=dict(schema="hepta.runtime.complete-host-projection-native.v1",status="PASS",cases=len(rows),counts=counts,native_calls=calls,
   source_inputs=before,complete_original_host_serialize=True,selector_domains_explicit=True,old_none_field_order_retained=True,
   new_native_jobs_all_five_roles=True,protected_and_privileged_actions_complete=True,wide_payloads_exceed_8MiB=True,
   original_observer_proof_sha256=SHA(a.oracle_proof.read_bytes()),public_runtime_route_qualified=False,actual_installed_borrow_qualified=False,
   elapsed_seconds=time.monotonic()-started)
  (a.output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:v for k,v in report.items() if k!="source_inputs"}),flush=True)
 except BaseException:
  (a.output/"failures.json").write_text(json.dumps(failures,ensure_ascii=False,indent=2)+"\n")
  (a.output/"traceback.txt").write_text(traceback.format_exc())
  if rust.poll() is None:rust.kill();rust.wait()
  raise
if __name__=="__main__":main()
