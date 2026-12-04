#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare native startup policy with complete actual CPython startups; locale resolution remains an explicit observation boundary."""
from pathlib import Path
import argparse,ast,base64,ctypes,hashlib,io,itertools,json,os,random,signal,struct,subprocess,sys,time
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
QUERY=int.from_bytes(b"HOBSPR01","little");RESPONSE=int.from_bytes(b"HOBSPS01","little")
C_SOURCE=r'''
#define _GNU_SOURCE
#include <locale.h>
#include <langinfo.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int emit(const char *p){uint64_t n=strlen(p);if(write(1,&n,8)!=8)return 1;while(n){ssize_t k=write(1,p,n);if(k<=0)return 1;p+=k;n-=k;}return 0;}
int main(void){
 if(!setlocale(LC_CTYPE,"C"))return 2;
 const char *name=setlocale(LC_CTYPE,"");
 if(!name)name=setlocale(LC_CTYPE,NULL);
 if(!name || emit(name) || emit(nl_langinfo(CODESET)))return 3;
 const char *targets[]={"C.UTF-8","C.utf8","UTF-8",NULL};
 for(int i=0;targets[i];++i){if(setlocale(LC_CTYPE,targets[i])){
   const char *c=nl_langinfo(CODESET);if(c&&*c)return emit(targets[i])||emit(c);
 }}
 return emit("")||emit("");
}
'''
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","manifest","codec-manifest","retained-original","output"):p.add_argument("--"+key,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);p.add_argument("--codec-manifest-sha256",required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(root/"scripts"));from hia_native_loader import NativeModule
 source=(root/"native/host_observation_startup_policy.hepta").read_bytes()
 inspect=(root/"src/mcp/runtime/inspect.rs").read_bytes()
 assert PIN(inspect)["sha256"]=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
 marker=b'const HARDWARE_CODE: &str = r#"';i=inspect.index(marker)+len(marker);script=inspect[i:inspect.index(b'"#;',i)]
 tree=ast.parse(script);original_nodes=[n for n in tree.body if isinstance(n,(ast.Import,ast.ImportFrom)) or isinstance(n,ast.FunctionDef) and n.name in ("read","cmd")]
 assert len([n for n in original_nodes if isinstance(n,ast.FunctionDef)])==2
 original_module=ast.Module(body=original_nodes,type_ignores=[]);original_code=ast.unparse(original_module)
 assert ast.dump(ast.parse(original_code),include_attributes=False)==ast.dump(original_module,include_attributes=False)
 original_tail=r'''
import ctypes,codecs,io,locale,sys
lib=ctypes.CDLL(None)
ep=ctypes.POINTER(ctypes.c_char_p).in_dll(lib,"environ")
entries=[];i=0
while ep[i]:
 entries.append(bytes(ep[i]).hex());i+=1
x=io.TextIOWrapper(io.BytesIO(b""))
result={"utf8_mode":sys.flags.utf8_mode,"locale":locale.setlocale(locale.LC_CTYPE),"codeset":locale.nl_langinfo(locale.CODESET),
 "text_codec":codecs.lookup(x.encoding).name,"filesystem_codec":codecs.lookup(sys.getfilesystemencoding()).name,
 "filesystem_errors":sys.getfilesystemencodeerrors(),"raw_environment":entries,"read":read(sys.argv[1]),
 "cmd":cmd(["/usr/bin/printf",r"\351\200\r\n"])}
sys.stdout.buffer.write(json.dumps(result,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()+b"\n")
'''
 oracle=original_code+"\n"+original_tail
 (out/"whole-original-functions.py").write_text(oracle)
 (out/"locale-original.c").write_text(C_SOURCE)
 cpath=out/"locale-original";build=subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror",str(out/"locale-original.c"),"-o",str(cpath)],capture_output=True)
 (out/"original-compile.stdout").write_bytes(build.stdout);(out/"original-compile.stderr").write_bytes(build.stderr);assert build.returncode==0
 fixture=out/"read-fixture.bin";fixture.write_bytes(b"A\xe9\x80\r\n")
 lib=ctypes.CDLL(None,use_errno=True);lib.execve.argtypes=[ctypes.c_char_p,ctypes.POINTER(ctypes.c_char_p),ctypes.POINTER(ctypes.c_char_p)];lib.execve.restype=ctypes.c_int
 def execute(path,args,env,folder,label):
  argv=[os.fsencode(path),*(os.fsencode(x) for x in args)]
  av=(ctypes.c_char_p*(len(argv)+1))(*argv,None);ev=(ctypes.c_char_p*(len(env)+1))(*env,None)
  stdout=folder/(label+".stdout");stderr=folder/(label+".stderr")
  with stdout.open("xb") as f,stderr.open("xb") as e:
   pid=os.fork()
   if pid==0:
    try:
     os.dup2(f.fileno(),1);os.dup2(e.fileno(),2)
     null=os.open("/dev/null",os.O_RDONLY);os.dup2(null,0)
     lib.execve(argv[0],av,ev)
     os.write(2,("ORACLE_EXEC_ERRNO="+str(ctypes.get_errno())+"\n").encode())
    finally:os._exit(127)
   deadline=time.monotonic()+60
   while True:
    got,status=os.waitpid(pid,os.WNOHANG)
    if got==pid:break
    if time.monotonic()>deadline:
     os.kill(pid,signal.SIGKILL);os.waitpid(pid,0);raise RuntimeError("Original startup timed out")
    time.sleep(0.005)
  return os.waitstatus_to_exitcode(status),stdout.read_bytes(),stderr.read_bytes()
 def decoded_spans(raw,count):
  at=0;spans=[]
  for _ in range(count):
   assert len(raw)-at>=8;n=struct.unpack_from("<Q",raw,at)[0];at+=8;assert n<=len(raw)-at
   spans.append(raw[at:at+n]);at+=n
  assert at==len(raw);return spans
 def env_wire(rows):return b"".join(PACK(len(row))+row for row in rows)
 def request(rows,observations,platform=1):
  env=env_wire(rows);loc,codeset,target,tcodeset=observations
  return PACK(QUERY,1,platform,len(rows),len(env),len(loc),len(codeset),len(target),len(tcodeset),0,0,0)+env+loc+codeset+target+tcodeset
 def codec_kind(name):return {"utf-8":1,"ascii":2}.get(name,3)
 oldraw=a.retained_original.read_bytes();assert PIN(oldraw)["sha256"]=="f9912f8b2a8640811b1623ea748e7fc8c77c420983e3befa73596dc566fa1db3"
 retained=json.loads(oldraw);cases=[]
 for row in retained["records"]:cases.append(("retained/"+row["name"],[os.fsencode(k)+b"="+os.fsencode(v) for k,v in row["initial_environment"].items()],row))
 loc_values=[None,b"",b"C",b"POSIX",b"C.UTF-8",b"C.utf8",b"en_US.UTF-8",b"invalid-name",b"UTF-8"]
 utf_values=[None,b"",b"0",b"1",b"bad",b"01"]
 coerce_values=[None,b"",b"0",b"1",b"warn"]
 for key,value,utf,coerce in itertools.product((b"LC_ALL",b"LC_CTYPE",b"LANG"),loc_values,utf_values,coerce_values):
  env=[b"PATH=/usr/bin:/bin",b"UNAFFECTED=preserved \xff bytes"]
  for k,v in ((key,value),(b"PYTHONUTF8",utf),(b"PYTHONCOERCECLOCALE",coerce)):
   if v is not None:env.append(k+b"="+v)
  cases.append(("single/"+str(len(cases)),env,None))
 for all_value,ctype,utf,coerce in itertools.product((b"",b"C",b"POSIX",b"C.UTF-8",b"en_US.UTF-8",b"invalid"),(b"",b"C",b"C.UTF-8",b"en_US.UTF-8",b"invalid"),(None,b"0",b"1"),(None,b"0",b"warn")):
  env=[b"LANG=C.utf8",b"LC_ALL="+all_value,b"LC_CTYPE="+ctype]
  if utf is not None:env.append(b"PYTHONUTF8="+utf)
  if coerce is not None:env.append(b"PYTHONCOERCECLOCALE="+coerce)
  cases.append(("priority/"+str(len(cases)),env,None))
 for key in (b"LC_ALL",b"LC_CTYPE",b"PYTHONUTF8",b"PYTHONCOERCECLOCALE"):
  for first,second in ((b"",b"0"),(b"0",b"1"),(b"1",b"0"),(b"C",b"C.UTF-8"),(b"C.UTF-8",b"C"),(b"warn",b"0"),(b"0",b"warn")):
   cases.append(("duplicate/"+str(len(cases)),[b"PATH=/usr/bin",key+b"="+first,key+b"="+second,b"EMPTY=",b"without-equals"],None))
 for value in (b"",b"/nonexistent-observation-locale-path",b":",b"/usr/lib/locale",b"/nonexistent:/usr/lib/locale"):
  for initial in (b"C",b"C.UTF-8",b"en_US.UTF-8",b"invalid"):
   for utf in (b"0",b"1"):
    cases.append(("locpath/"+str(len(cases)),[b"LOCPATH="+value,b"LANG="+initial,b"PYTHONUTF8="+utf,b"PYTHONCOERCECLOCALE=warn"],None))
 cases += [("wide-many-entries",[b"X"+str(i).encode()+b"=raw-\xff" for i in range(5000)]+[b"LC_CTYPE=C",b"PYTHONUTF8=0",b"PYTHONCOERCECLOCALE=warn"],None),
           ("wide-unrelated-entry",[b"X="+b"a"*(127<<10),b"LC_ALL=C",b"PYTHONUTF8=0"],None),
           ("wide-locale-name",[b"LC_CTYPE="+b"a"*(127<<10),b"PYTHONUTF8=0"],None)]
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);codec=NativeModule(a.codec_manifest,manifest_sha256=a.codec_manifest_sha256)
 record=(out/"whole-native-buffers.bin").open("xb");rows=[];started=time.monotonic();fatal_count=0;decoded=0;controls=0
 def native(s,capacity=8192,workspace=512):
  code,output,work=module.invoke_raw(s,output_capacity=capacity,workspace_capacity=workspace,output_fill=165,workspace_fill=90)
  offset=record.tell();record.write(PACK(len(s),code,len(output),len(work))+s+output+work)
  if workspace>=256:assert work[256:]==b"\x5a"*(workspace-256)
  return code,output,work,offset
 try:
  for index,(label,env,old) in enumerate(cases):
   folder=out/str(index).zfill(4);folder.mkdir()
   (folder/"input-environment.json").write_text(json.dumps([x.hex() for x in env])+"\n")
   status,cbytes,cerr=execute(cpath,[],env,folder,"locale")
   assert status==0 and cerr==b"",(label,status,cerr)
   observations=decoded_spans(cbytes,4);s=request(env,observations)
   status,stdout,stderr=execute(Path(sys.executable),["-B","-c",oracle,str(fixture)],env,folder,"python")
   code,output,work,offset=native(s,max(8192,2*len(s)+4096))
   assert code<len(output) and code>=128,(label,code)
   value=output[:code];header=struct.unpack_from("<16Q",value);assert header[0]==RESPONSE and header[12:]==(0,0,0,0)
   assert output[code:]==b"\xa5"*(len(output)-code)
   if status==1:
    assert header[1]==1 and header[2:10]==(0,0,0,0,0,0,0,0) and header[11]==0,(label,header)
    assert stdout==b"" and value[128:]==stderr and header[10]==len(stderr),(label,status,value[128:],stderr)
    fatal_count+=1;comparison="complete-original-fatal-stderr"
   else:
    assert status==0 and header[1]==0,(label,status,stderr,header)
    result=json.loads(stdout);loc=result["locale"].encode();codeset=result["codeset"].encode()
    expected_env=[bytes.fromhex(x) for x in result["raw_environment"]];env_bytes=env_wire(expected_env)
    coerce=int(env!=expected_env)
    expected=PACK(RESPONSE,0,result["utf8_mode"],codec_kind(result["text_codec"]),codec_kind(result["filesystem_codec"]),len(loc),len(codeset),len(expected_env),len(env_bytes),len(stderr),0,coerce,0,0,0,0)+loc+codeset+env_bytes+stderr
    assert value==expected,(label,header,struct.unpack_from("<16Q",expected),value[128:250],expected[128:250])
    assert result["filesystem_errors"]=="surrogateescape"
    if old is not None:
     prior=old["result"];assert result["locale"]==prior["locale_ctype"] and result["codeset"]==prior["locale_encoding"] and result["utf8_mode"]==prior["utf8_mode"]
     assert result["read"]==prior["original_read"] and result["cmd"]==prior["original_cmd"] and stderr.decode()==old["stderr"]
    encoding="utf-8" if header[3]==1 else "ascii"
    assert header[3] in (1,2),"A new real codec requires its own decoder successor"
    data=b"A\xe9\x80\r\n";q=PACK(int.from_bytes(b"HOBERQ01","little"),1,header[3],1,1,len(data),0,0)+data
    cr,co,cw=codec.invoke_raw(q,output_capacity=256,workspace_capacity=64,output_fill=165,workspace_fill=90)
    text=result["read"].encode();expected_codec=PACK(int.from_bytes(b"HOBERS01","little"),0,len(text),0,0,0,header[3],1)+text
    assert cr==len(expected_codec) and co==expected_codec+b"\xa5"*(256-len(expected_codec)) and cw[16:]==b"\x5a"*48
    record.write(PACK(len(q),cr,len(co),len(cw))+q+co+cw);decoded+=1
    comparison="whole-environment-flags-locale-codeset-warnings-and-original-read"
   rows.append(dict(index=index,label=label,input=PIN(s),native_code=code,original_exit=status,original_stdout=PIN(stdout),original_stderr=PIN(stderr),complete_native_record_offset=offset,comparison=comparison))
   if index%100==0:print("STARTUP",index,len(cases),flush=True)
  good=request([b"LC_CTYPE=C",b"PYTHONCOERCECLOCALE=warn"],[b"C",b"ANSI_X3.4-1968",b"C.UTF-8",b"UTF-8"])
  code,baseline,_,_=native(good);want=baseline[:code]
  for cap in (0,1,127,len(want)-1,len(want),len(want)+1):
   got,data,work,_=native(good,cap)
   if cap<len(want):assert got==0xfffffffe and data==b"\xa5"*cap
   else:assert got==len(want) and data==want+b"\xa5"*(cap-len(want))
   controls+=1
  for amount in (0,1,255,256,257):
   got,data,work,_=native(good,8192,amount)
   if amount<256:assert got==0xfffffffe and data==b"\xa5"*8192 and work==b"\x5a"*amount
   else:assert got==len(want) and data==want+b"\xa5"*(8192-len(want))
   controls+=1
  malformed=[good[:n] for n in range(96)]
  for offset,value in ((0,0),(8,0),(8,2),(16,0),(16,3),(24,2**64-1),(32,0),(40,0),(48,2**64-1),(56,2**64-1),(64,2**64-1),(72,1),(80,1),(88,1)):
   s=bytearray(good);struct.pack_into("<Q",s,offset,value);malformed.append(bytes(s))
  for index,s in enumerate(malformed):
   got,data,work,_=native(s)
   assert got==0xffffffff and data==b"\xa5"*8192 and work==b"\x5a"*512,("malformed",index)
   controls+=1
  assert (root/"native/host_observation_startup_policy.hepta").read_bytes()==source
  report=dict(schema="hepta.runtime.host-observation-startup-policy-native.v1",status="PASS",actual_startup_cases=len(rows),retained_original_cases=len(retained["records"]),fatal_cases=fatal_count,integrated_codec_reads=decoded,malformed_and_buffer_controls=controls,
    manifest_sha256=a.manifest_sha256,codec_manifest_sha256=a.codec_manifest_sha256,source=PIN(source),original_inspection=PIN(inspect),
    original_functions_ast_sha256=hashlib.sha256(ast.dump(original_module,include_attributes=False).encode()).hexdigest(),
    complete_actual_libc_observer=dict(source=PIN(C_SOURCE.encode()),binary=PIN(cpath.read_bytes())),cases=rows,elapsed_seconds=time.monotonic()-started,
    locale_path_resolution_native_qualified=False,other_text_codecs_qualified=False,complete_helper_startup_qualified=False,complete_hardware_network_public_qualified=False)
  (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:report[k] for k in ("status","actual_startup_cases","retained_original_cases","fatal_cases","integrated_codec_reads","malformed_and_buffer_controls","elapsed_seconds")}),flush=True)
 except BaseException as error:
  (out/"failure.json").write_text(json.dumps(dict(status="FAILED",error=repr(error),cases=rows),sort_keys=True,indent=2)+"\n");raise
 finally:record.close();codec.close();module.close()
if __name__=="__main__":main()
