# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Supplementary finite binary64 and integer inputs; Rust supplies all expected text."""
import json,math,pathlib,struct,sys
def make_cases():
 rows=[]
 def add(raw,label):
  assert 0<len(raw.encode())<=32
  rows.append({"ordinal":len(rows),"label":label,"number_json":raw})
 for exponent in range(2047):
  for mantissa in(0,1,(1<<52)-1):
   for sign in(0,1):
    bits=(sign<<63)|(exponent<<52)|mantissa
    value=struct.unpack("<d",struct.pack("<Q",bits))[0]
    assert math.isfinite(value)
    add(repr(value),"binary64-%016x"%bits)
 state=0x8c3c010cb4754c9d
 for index in range(2048):
  state^=(state<<13)&((1<<64)-1);state^=state>>7;state^=(state<<17)&((1<<64)-1);state&=(1<<64)-1
  bits=state
  if(bits>>52)&2047==2047:bits^=1<<52
  add(repr(struct.unpack("<d",struct.pack("<Q",bits))[0]),"random-%d"%index)
 for bit in range(65):
  for delta in(-2,-1,0,1,2):
   for sign in(-1,1):
    add(str(sign*((1<<bit)+delta)),"integer-%d-%d-%d"%(bit,delta,sign))
 for exponent in(-7,-6,-5,15,16,19,20,21,22):
  value=10.0**exponent
  for neighbor in(math.nextafter(value,-math.inf),value,math.nextafter(value,math.inf)):
   for sign in(-1,1):add(repr(sign*neighbor),"notation-%d-%s-%d"%(exponent,repr(neighbor),sign))
 for raw in("0","-0","0.0","-0.0","0e-400","-0e-400","1e-400","-1e-400",
             "2.4703282292062327e-324","2.4703282292062328e-324",
             "1.7976931348623157e308","-1.7976931348623157e308",
             "0.99999999999999999","-0.99999999999999999",
             "9007199254740991","9007199254740992","9007199254740993",
             "9223372036854775807","-9223372036854775808",
             "18446744073709551615","18446744073709551616",
             "1e20","1e21","1e-6","1e-7","1000000000000000100"):
  add(raw,"literal-"+raw)
 return rows
def main():
 out=pathlib.Path(sys.argv[1]);cases=make_cases()
 out.write_text("".join(json.dumps(x,sort_keys=True,separators=(",",":"))+"\n"for x in cases))
 print(json.dumps({"cases":len(cases),"expected_text_source":"complete original Rust canonical_js_number"}))
if __name__=="__main__":main()
