# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Raw serde_json::from_slice<JobRecord> domain, from the complete original declaration."""
import json
FIELDS=["execution_mode","system_jobctl","id","host","ssh_target","unit","remote_job_dir","executable","args","cwd","env_keys","created_unix_ms","idempotency_key","request_fingerprint","request_digest","launch_state","launch_error"]
def compact(v):return json.dumps(v,ensure_ascii=False,separators=(",",":")).encode()
def base():
 return dict(execution_mode="operator",system_jobctl=False,id="original-job",host="original-host",ssh_target="original-target",unit="hepta-runtime-job-original-job",remote_job_dir="/remote/jobs/original-job",executable="/bin/echo",args=["original","中🙂"],cwd=None,env_keys=["LANG"],created_unix_ms=123456789012345678901234567890,idempotency_key="key",request_fingerprint=18446744073709551615,request_digest=None,launch_state="launched",launch_error=None)
def cases():
 rows=[];b=base()
 def add(n,v):rows.append((n,compact(v)))
 def raw(n,v):rows.append((n,v))
 def change(n,k,v):x=base();x[k]=v;add(n,x)
 add("complete",b);add("minimal",{k:v for k,v in b.items()if k not in ["execution_mode","system_jobctl","cwd","idempotency_key","request_digest","launch_state","launch_error"]})
 add("reverse-order",dict(reversed(list(b.items()))))
 for k in FIELDS:
  x=base();del x[k];add("missing/"+k,x)
  for i,v in enumerate([None,False,True,0,-1,1.0,"",[],{},["x"],{"operator":None}]):change("typed/"+k+"/"+str(i),k,v)
  body=compact(b)
  raw("duplicate/"+k,body[:-1]+b","+compact(k)+b":"+compact(b[k])+b"}")
  raw("duplicate-before/"+k,b"{"+compact(k)+b":"+compact(b[k])+b","+body[1:])
 for n in [0,1,2**32-1,2**32,2**64-1,2**64,2**127-1,2**127,2**128-2,2**128-1,2**128,10**100]:
  change("u128/"+str(n),"created_unix_ms",n)
 for k in ["created_unix_ms","request_fingerprint"]:
  x=compact(base());needle=compact(k)+b":"+compact(base()[k])
  for value in [b"-0",b"-1",b"0.0",b"1e0",b"1E+0",b"0e9999",b"1e9999",b"01",b"+1",b"true",b"null",b'"12"']:
   raw("raw-number/"+k+"/"+value.decode(),x.replace(needle,compact(k)+b":"+value,1))
 for mode in ["isolated","operator","Operator","ISOLATED",{"operator":None},{"isolated":None},{"operator":0},{"operator":[]},{"operator":None,"x":None},[],None]:
  change("mode/"+repr(mode),"execution_mode",mode)
 for i in range(len(FIELDS)+2):add("sequence-length/"+str(i),[b[k]for k in FIELDS][:i]+(["extra"]if i>len(FIELDS)else[]))
 for i,k in enumerate(FIELDS):
  x=[b[n]for n in FIELDS];x[i]=None;add("sequence-null/"+k,x)
 for k in ["id","host","ssh_target","unit","remote_job_dir","executable","cwd","idempotency_key","request_digest","launch_state","launch_error"]:
  for i,v in enumerate(["\x00","中🙂","a\nb\r\t\\\"","/","not-a-digest"]):change("string/"+k+"/"+str(i),k,v)
 for k in ["args","env_keys"]:
  for i,v in enumerate([[],[""],["x",None],["x","中🙂","\x00"],{"a":"b"},[["x"]]]):change("sequence/"+k+"/"+str(i),k,v)
 for value in [b"null",b"1e9999999",b"340282366920938463463374607431768211456",b'"\\ud800"',b'"\\udc00"',b'"\\ud800\\udc00"',b'"\xff"',b'{"x":1,"x":2}',b'{"x":"\\ud800"}',b'["\\ud800",1e9999]',b"NaN",b"01",b'{"x":}']:
  raw("ignored/"+value.hex(),compact(b)[:-1]+b',"unknown":'+value+b"}")
 for depth in [1,23,24,25,63,126,127,128,129,256,1024]:
  raw("ignored-depth/"+str(depth),compact(b)[:-1]+b',"unknown":'+b"["*depth+b"0"+b"]"*depth+b"}")
 for value in [b'"\\ud800"',b'"\\udc00"',b'"\\ud800\\udc00"',b'"\xff"',b'"\\u0000"']:
  raw("known-unicode/"+value.hex(),compact(b).replace(b'"original-host"',value,1))
 for prefix,suffix in [(b"",b""),(b" \r\n\t",b" \r\n\t"),(b"\xef\xbb\xbf",b""),(b"",b"x"),(b"",b"\x00")]:raw("outer/"+prefix.hex()+"/"+suffix.hex(),prefix+compact(b)+suffix)
 for value in [b"null",b"true",b"0",b"{}",b"[]",b"",b"{",b'{"id":1}',b'[',b'"str"']:raw("root/"+value.hex(),value)
 assert len({n for n,_ in rows})==len(rows)
 return rows
