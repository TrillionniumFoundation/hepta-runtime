# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed raw-byte original UniqueJson observations, including bounded edges."""
from pathlib import Path
import argparse,hashlib,json,random
H=lambda x:hashlib.sha256(x).hexdigest()
def cases():
    rows=[]
    def add(name,raw,lanes=None):
        if isinstance(raw,str):raw=raw.encode("utf-8")
        rows.append(dict(id=len(rows),name=name,hex=raw.hex(),bytes=len(raw),sha256=H(raw),lanes=lanes or [65536]))
    for raw in (b"",b" ",b"\n\t\r ",b"null",b"true",b"false",b"0",b"-0",b"1",b"-1",b"1.0",b"1e0",b"1E+20",b"-0.0",b"5e-324",b"1.7976931348623157e308",b"18446744073709551615",b"18446744073709551616",b"-9223372036854775809",b"1e400",b"0e400",b"-0e400",b"1e-400",b"1e2147483648",b"0e2147483648",b"1e-2147483648",b'""',b'"\\u0000"',b'"\\ud83e\\udded"',b"[]",b"{}",b'{"a":[1,2.50,{},null],"b":true}'):
        add("literal-"+str(len(rows)),raw)
    invalid=(b"[",b"{",b"[1,",b'{"a":',b'{"a"',b'{"a" 1}',b'{"a":1 "b":2}',b"[1 2]",b"[1,]",b'{"a":1,}',b'{"a":1} x',b"nul",b"nulf",b"truX",b"falze",b"--1",b"00",b"01",b"-",b"-x",b"1.",b"1.x",b"1e",b"1e+",b"1ex",b"1e+x",b"+1",b"NaN",b"Infinity",b'"',b'"\\',b'"\\x"',b'"\\u000X"',b'"\\ud800"',b'"\\ud800x"',b'"\\ud800\\x00"',b'"\\ud800\\u0000"',b'"\\udc00"',b'"\xff"',b"\xef\xbb\xbfnull",b"null\0",b"{0:1}",b'{"a":true,false:0}')
    for raw in invalid:add("invalid-"+str(len(rows)),raw,[65536,1]if len(raw)<20 else None)
    for b in range(256):add("raw-byte-%03d"%b,b'{"s":"'+bytes([b])+b'"}')
    for raw in (b'"\xc2\xa0"',b'"\xe0\xa0\x80"',b'"\xed\x9f\xbf"',b'"\xf0\x90\x80\x80"',b'"\xf4\x8f\xbf\xbf"',b'"\xc0\x80"',b'"\xe0\x80\x80"',b'"\xed\xa0\x80"',b'"\xf4\x90\x80\x80"',b'"\xf5\x80\x80\x80"',b'"\xc2\\""',b'"\xe0\xa0"',b'"\xff\\u0000"'):
        add("utf8-"+str(len(rows)),raw,[1,7,65536])
    for k in ("","a","a\nb","a\0b","a\\b",'"',"é","🧭","\uffff","\U00010000","$serde_json::private::RawValue"):
        key=json.dumps(k,ensure_ascii=False).encode()
        escaped=json.dumps(k,ensure_ascii=True).encode()
        for value in (b"null",b"0",b"true",b'"x"',b"[]",b'{"z":[1,2]}'):
            add("duplicate-"+str(len(rows)),b"{"+key+b":0,"+escaped+b":"+value+b"}")
        add("decoded-key-"+str(len(rows)),b"{"+key+b":1,"+escaped+b":2}",[1,7,65536])
    for raw in (b'{"a":0,"a":}',b'{"a":0,"a":1e400}',b'{"a":0,"a":{"x":0,"x":1}}',b'{"a":0,"a":[{"x":0,"x":1}]}',b'{"a":0,"a":{"x":0,"y":1},"a":2}',b'{"x":0,"y":{"x":1},"z":{"x":2}}',b'{\n"a":0,\n"a":1}',b'{"a":0,\n"a": 1 \n}',b'{\r\n"a":0,\r\n"a":1}',b'{"a\\nb":0,"a\\nb":1}',b'{"a":0,"\\u0061":2}',b'{"\\u0061":0,"a":2}'):
        add("precedence-"+str(len(rows)),raw,[1,3,65536])
    magic="$serde_json::private::RawValue"
    for value in (None,False,True,0,3.14,{},[],{"x":1},"1",'"text"','{"a":1,"a":2}',"invalid",["raw"]):
        for obj in ({magic:value},{magic:value,"other":1},{"first":1,magic:value}):
            add("ordinary-magic-"+str(len(rows)),json.dumps(obj,ensure_ascii=False,separators=(",",":")))
    for depth in (0,1,2,32,125,126,127,128,129):
        for typ in ("array","object"):
            left,right=(b"[",b"]")if typ=="array"else(b'{"k":',b"}")
            for middle in (b"null",b'{"a":1,"a":2}'):
                add("depth-%s-%d-%d"%(typ,depth,len(middle)),left*depth+middle+right*depth,[7,65536])
    rng=random.Random(0x484941)
    for count in (1,2,3,4,7,16,31,128,1024,4096):
        keys=["k%06d"%i for i in range(count)]
        for order in ("sorted","reverse","random"):
            arr=keys[:]
            if order=="reverse":arr.reverse()
            if order=="random":rng.shuffle(arr)
            raw=b"{"+b",".join(json.dumps(k).encode()+b":null"for k in arr)+b"}"
            add("avl-%s-%d"%(order,count),raw)
            duplicate=json.dumps(arr[count//2]).encode()
            add("avl-duplicate-%s-%d"%(order,count),raw[:-1]+b","+duplicate+b':{"valid":true}}')
    long_key="🧭"*35000
    key=json.dumps(long_key,ensure_ascii=False).encode()
    add("long-duplicate-key",b"{"+key+b":0,"+key+b":1}",[65536,4096])
    for n in (65535,65536,65537,131071):
        add("string-chunk-%d"%n,b'"'+b"x"*n+b'"')
    for n in (8388607,8388608):
        add("external-spaces-%d"%n,b"null"+b" "*(n-4))
    add("external-string-exact-8MiB",b'"'+b"x"*(8388608-2)+b'"')
    return rows
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--output",type=Path,required=True);a=ap.parse_args()
    rows=cases();a.output.mkdir(mode=0o700,exist_ok=False)
    raw=b"".join(json.dumps(r,ensure_ascii=True,separators=(",",":")).encode()+b"\n"for r in rows)
    stdin=b"".join(json.dumps({"op":"unique_json","hex":r["hex"]},separators=(",",":")).encode()+b"\n"for r in rows)
    (a.output/"cases.jsonl").write_bytes(raw);(a.output/"unique.stdin").write_bytes(stdin)
    manifest=dict(schema="hepta.runtime.rea-unique-json-raw-cases.v1",cases=len(rows),observations=sum(len(r["lanes"])for r in rows),input_bytes=sum(r["bytes"]for r in rows),cases_bytes=len(raw),cases_sha256=H(raw),stdin_bytes=len(stdin),stdin_sha256=H(stdin),native_qualified=False,public_qualified=False)
    (a.output/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    print(json.dumps(manifest,sort_keys=True))
if __name__=="__main__":main()
