# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete JSON inputs; the unchanged full Rust crate supplies canonical text/digests."""
import json,pathlib,sys
def make_cases(number_cases):
 rows=[]
 def add(raw,label,sort_budget=65536,out_size=65536):
  rows.append({"ordinal":len(rows),"label":label,"value_json":raw,"sort_budget":sort_budget,"out_size":out_size,"fragmented":len(raw.encode())<1024 and len(rows)%71==0})
 def encode(value):return json.dumps(value,ensure_ascii=False,separators=(",",":"))
 for value in[None,False,True,"","\"\\","/","<>&","line\u2028paragraph\u2029",*map(chr,range(32)),"a"*127,"😀\ue000𐀀\U0010ffff","a\0b\nc\r\t\b\f"]:
  add(encode(value),"primitive-"+str(len(rows)),out_size=8 if len(encode(value).encode())<200 else 65536)
 indices=sorted(set(range(0,len(number_cases),113))|set(range(len(number_cases)-80,len(number_cases))))
 for i in indices:add(number_cases[i]["number_json"],"number-"+str(i),out_size=8)
 keys=["","\0","a","aa","a\0","a😀","a\ue000","\ud7ff","\ue000","\uffff","𐀀","😀","\U0001ffff","\U0010ffff"]
 for turn in range(len(keys)):
  order=keys[turn:]+keys[:turn]
  raw="{"+",".join(encode(k)+":"+str((j+1)*9007199254740993)for j,k in enumerate(order))+"}"
  add(raw,"utf16-rotation-"+str(turn),sort_budget=1 if turn<2 else 65536,out_size=31)
 for a in keys:
  for b in("\ue000","𐀀"):
   add("{"+encode(a)+":1,"+encode(b)+":2}","utf16-pair-"+str(len(rows)),out_size=9)
 for raw in['{"a":1,"a":2}','{"\\u0061":1,"a":2}','{"😀":1,"\\ud83d\\ude00":2}','{"x":null,"x":{"b":3,"a":2}}']:
  add(raw,"duplicate-"+str(len(rows)),sort_budget=1,out_size=8)
 for depth in range(121):
  add("["*depth+"1.0"+"]"*depth,"array-depth-"+str(depth))
  add('{"x":'*depth+'"text"'+ "}"*depth,"object-depth-"+str(depth))
 token="$serde_json::private::RawValue"
 for outer in range(60,69):
  inner="["*65+"1"+"]"*65
  add("["*outer+"{"+encode(token)+":"+encode(inner)+"}"+"]"*outer,"raw-context-depth-"+str(outer+65))
 for inner in["null","true","-0.0",'{"\\ue000":2,"\\ud800\\udc00":1}',"[1.0,1000000000000000100,1e-7]",'{"a":1,"a":2}']:
  add("{"+encode(token)+":"+encode(inner)+"}","raw-context-"+str(len(rows)),out_size=8)
 for size in(0,1,7,8,9,47,48,49,65529,65530,65531,65532,65533,65536,65537,131071):
  add(encode("a"*size),"ascii-bytes-"+str(size))
 for size in(7,8,9,1024,16384):
  add(encode("\0"*size),"nul-expansion-"+str(size))
 for size in(16383,16384,16385):
  add(encode("😀"*size),"unicode-chunks-"+str(size))
 for count in(0,1,63,64,65,257,1024):
  nums=[number_cases[(j*97+101)%len(number_cases)]["number_json"]for j in range(count)]
  add("["+",".join(nums)+"]","number-array-"+str(count))
 for turn in range(32):
  obj={keys[j]:[keys[(j+turn)%len(keys)],{"z":j,"a":turn},None,False]for j in range(len(keys))}
  add(encode(obj),"nested-object-"+str(turn),out_size=47)
 return rows
def main():
 numbers=[json.loads(x)for x in pathlib.Path(sys.argv[1]).read_bytes().split(b"\n")if x]
 rows=make_cases(numbers);out=pathlib.Path(sys.argv[2]);out.mkdir(mode=0o700,exist_ok=False)
 (out/"canonical-cases.jsonl").write_text("".join(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n"for row in rows))
 (out/"canonical-reference.stdin").write_bytes(b"".join(b'{"op":"canonical","value":'+row["value_json"].encode()+b"}\n"for row in rows))
 print(json.dumps({"cases":len(rows),"fragmented":sum(row["fragmented"]for row in rows),"reference":"complete unchanged Rust write_canonical and canonical_digest","native_executed":False}),flush=True)
if __name__=="__main__":main()
