#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify known-Value compact input against every original retained serializer result."""
from pathlib import Path
import argparse,ctypes,hashlib,json,struct,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule,NativeRejected
from tests.hia_native.known_value_graph_native import Caller,PACK,SHA
INPUT_PIN="8164a16ce7ad8fdeef3ea24073c4e244136d67a8a6fb569454100fe79fab6532"
OUTPUT_PIN="46104afc06bfdf7516f3cc33842328da0ca787273ee187a6257a88c5c418d2eb"
ORACLE_PIN="0e7ab5f3435a3638a1de51706645959af892f39aa6214238e656bc08b2a5c451"
def frame(raw,mode=0):return b"HJVJQ001"+PACK(1,mode,len(raw),0,0,0,0)+raw
def reverse_root_object(raw):
 if not raw.startswith(b"{")or raw==b"{}":return raw
 chunks=[];begin=1;depth=0;quoted=False;escaped=False
 for i in range(1,len(raw)-1):
  b=raw[i]
  if quoted:
   if escaped:escaped=False
   elif b==92:escaped=True
   elif b==34:quoted=False
  elif b==34:quoted=True
  elif b in [91,123]:depth+=1
  elif b in [93,125]:depth-=1
  elif b==44 and depth==0:chunks.append(raw[begin:i]);begin=i+1
 assert not quoted and depth==0
 chunks.append(raw[begin:-1]);return b"{"+b",".join(reversed(chunks))+b"}"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["manifest","retained","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 retained=json.loads((a.retained/"report.json").read_text());assert retained["status"]=="PASS"and retained["original_oracle_sha256"]==ORACLE_PIN
 rawin=(a.retained/"oracle-input.bin").read_bytes();rawout=(a.retained/"oracle-output.bin").read_bytes()
 assert SHA(rawin)==INPUT_PIN and SHA(rawout)==OUTPUT_PIN
 rows=retained["cases"];assert len(rows)==22672
 cursor=ipos=0;valid=refused=permuted=0;results=[];controls=[];boundary=None
 with NativeModule(a.manifest,manifest_sha256=SHA(a.manifest.read_bytes()))as module:
  native=Caller(module)
  try:
   for index,row in enumerate(rows):
    isize=struct.unpack_from("<Q",rawin,ipos)[0];ipos+=8;original_request=rawin[ipos:ipos+isize];ipos+=isize
    status,gsize,csize,psize=struct.unpack_from("<QQQQ",rawout,cursor);cursor+=32
    graph=rawout[cursor:cursor+gsize];cursor+=gsize
    compact=rawout[cursor:cursor+csize];cursor+=csize
    pretty=rawout[cursor:cursor+psize];cursor+=psize
    assert row["index"]==index
    if status:
     assert status==1 and row["status"]=="ORIGINAL_VALUE_ADMISSION_REFUSAL"and original_request[:8]==b"HJVRAW01"and not gsize and not csize
     assert SHA(pretty)==row["diagnostic_sha256"];refused+=1;results.append(dict(index=index,category=row["category"],status="ORIGINAL_VALUE_ADMISSION_REFUSAL_RETAINED"));continue
    assert row["status"]=="PASS"and SHA(compact)==row["compact_sha256"]and SHA(pretty)==row["pretty_sha256"]
    requests=[("original-known-compact",compact)]
    reversed_value=reverse_root_object(compact)
    if reversed_value!=compact:requests.append(("reverse-object-key-order",reversed_value));permuted+=1
    for label,source in requests:
     for mode,wanted in [(0,compact),(1,pretty)]:
      try:head,body=native(frame(source,mode))
      except NativeRejected as exc:raise AssertionError((index,row["category"],label,mode,hex(exc.code),source[:300]))from exc
      assert head[:24]==b"HJVPRS01"+PACK(mode,len(wanted))and head[32:]==bytes(32),(index,row["category"],label,mode,"header",head)
      assert body==wanted,(index,row["category"],label,mode,"whole-result",body[:200],wanted[:200],len(body),len(wanted))
    valid+=1;results.append(dict(index=index,category=row["category"],status="PASS",compact_bytes=len(compact),pretty_bytes=len(pretty),compact_sha256=SHA(compact),pretty_sha256=SHA(pretty),reverse_object_checked=len(requests)==2))
    if boundary is None and compact.startswith(b"{")and len(compact)>20 and len(compact)<200 and b"."not in compact and b"e"not in compact:boundary=(compact,pretty)
    if row["category"].startswith("explicit-known-wide")or row["category"].startswith("explicit-known-depth"):print("VALUE_JSON_FRONTIER",row["category"],len(pretty),flush=True)
   assert ipos==len(rawin)and cursor==len(rawout)and valid==17737 and refused==4935
   calls=native.calls;growths=native.grows
  finally:native.close()
  assert boundary is not None
  good=frame(boundary[0],1);expected=boundary[1]
  bad=[]
  bad.extend(good[:n]for n in range(64))
  for off,value in [(8,0),(8,2),(16,2),(24,0),(24,(1<<64)-1),(32,1),(40,1),(48,1),(56,1)]:
   w=bytearray(good);struct.pack_into("<Q",w,off,value);bad.append(bytes(w))
  bad.extend([good[:-1],good+b"x"])
  invalid_json=[b"",b" ",b"[",b"{",b"[0,]",b'{"x":}',b'{"x":1,}',b"true false",b"undefined",b'"unterminated',b'"\\x"',b'"\xff"',b'"\xc0\x80"',b'"\xed\xa0\x80"',b'"\xf4\x90\x80\x80"',b'"\\ud800"',b'"\\udc00"',b'"\\ud800x"',b'{"a":1,"a":2}',b'{"a":1,"\\u0061":2}',b'{"":1,"":2}',b'{"x":{"a":1,"a":2}}',b"NaN",b"Infinity",b"-Infinity",b"1e999",b"-1e999",b"1e1",b"1.00",b"-0",b"0.00",b"1e+00",b"1E0",b"01",b"-01",b"+1",b".1",b"1.",b"1e",b"1e+",b"18446744073709551616",b"-9223372036854775809",b"1e"+b"9"*9000]
  bad.extend(frame(x)for x in invalid_json)
  for index,wire in enumerate(bad):
   code,out,work=module.invoke_raw(wire,output_capacity=4096,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
   assert code==0xffffffff and out==b"\xc7"*4096,("invalid-known-input",index,hex(code),wire[:192])
   controls.append(dict(category="invalid-known-input",index=index,code=code,status="PASS"))
  needwork=0;first=None;ext=None
  for _ in range(8):
   code,out,work=module.invoke_raw(good,output_capacity=32,workspace_capacity=needwork,output_fill=0xc7,workspace_fill=0xd1)
   assert code==0xffffffd0 and out[:8]==b"HGRWS002"
   kind,needed,reserved=struct.unpack_from("<QQQ",out,8);assert reserved==0
   if kind==1:
    assert needed>needwork
    if first is None:first=needed
    needwork=needed
   else:
    assert kind==2;ext=needed;break
  assert ext==64+len(expected)and first is not None
  response=None
  for outcap in sorted(set([0,1,31,32,63,ext-1,ext,ext+37])):
   for workcap in sorted(set([0,1,first-1,first,needwork-1,needwork,needwork+29])):
    code,out,work=module.invoke_raw(good,output_capacity=outcap,workspace_capacity=workcap,output_fill=0xc7,workspace_fill=0xd1)
    if outcap<32:assert code==0xfffffffe and out==b"\xc7"*outcap and work==b"\xd1"*workcap
    elif workcap<first:assert code==0xffffffd0 and out==b"HGRWS002"+PACK(1,first,0)+b"\xc7"*(outcap-32)and work==b"\xd1"*workcap
    elif workcap<needwork:assert code==0xffffffd0 and out==b"HGRWS002"+PACK(1,needwork,0)+b"\xc7"*(outcap-32)
    elif outcap<ext:assert code==0xffffffd0 and out==b"HGRWS002"+PACK(2,ext,0)+b"\xc7"*(outcap-32)
    else:
     assert code==64 and out[:24]==b"HJVPRS01"+PACK(1,len(expected))and out[32:64]==bytes(32)and out[64:ext]==expected and out[ext:]==b"\xc7"*(outcap-ext)
     if response is None:response=out[:ext]
     else:assert response==out[:ext]
    assert work[needwork:]==b"\xd1"*max(0,workcap-needwork)
    controls.append(dict(category="complete-buffer-boundary",output=outcap,workspace=workcap,code=code,status="PASS"))
 report=dict(schema="hepta.runtime.known-value-json.native.v1",status="PASS",input_cases=len(rows),complete_original_known_values=valid,original_value_admission_refusals_retained=refused,reverse_object_order_cases=permuted,whole_buffer_and_refusal_controls=len(controls),native_calls=calls,growths=growths,original_oracle_sha256=ORACLE_PIN,manifest_sha256=SHA(a.manifest.read_bytes()),original_input_corpus_sha256=SHA(rawin),original_output_corpus_sha256=SHA(rawout),retained_report_sha256=SHA((a.retained/"report.json").read_bytes()),original_known_number_words_preserved=True,rawvalue_reparsed=False,public_process_business=False,elapsed_seconds=time.monotonic()-start,cases=results,controls=controls)
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in ["cases","controls"]}),flush=True)
if __name__=="__main__":main()
