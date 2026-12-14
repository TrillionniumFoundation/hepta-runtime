# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare raw field/type/boundary cases with actual original serde."""
import json
def encode(v):return json.dumps(v,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()
def vectors(large=True):
    base=dict(text='{"version":3,"mappings":""}',collection="summary",offset=0,limit=64)
    fields=("text","expected_analysis_sha256","collection","offset","limit","generated_position")
    yield "minimal",encode(base)
    for name in fields:
        for i,value in enumerate((None,True,False,0,-1,1.25,"", "x", "漢字🙂\0\n",[],{},[1,2])):yield "type-"+name+"-"+str(i),encode(dict(base,**{name:value}))
        v=dict(base,expected_analysis_sha256=None,generated_position=None)
        yield "duplicate-"+name,encode(v)[:-1]+b','+encode(name)+b':'+encode(v[name])+b'}'
        yield "duplicate-no-colon-"+name,encode(v)[:-1]+b','+encode(name)+b'}'
        yield "escaped-key-"+name,encode(v).replace(encode(name),('"\\u%04x'%ord(name[0])+name[1:]+'"').encode(),1)
    for name in base:
        v=dict(base);del v[name];yield "missing-"+name,encode(v)
    for i,name in enumerate(("unknown","path","expected_sha256","Text","", "x"*25,"🙂")):yield "unknown-"+str(i),encode(dict(base,**{name:None}))
    for i,value in enumerate(("summary","sources","names","mappings",{"summary":None},{"sources":None},{"names":None},{"mappings":None},{"summary":True},{"summary":None,"names":None},"Summary","unknown")):
        yield "collection-"+str(i),encode(dict(base,collection=value))
    seq=[base["text"],None,"summary",0,64,None]
    for n in range(9):yield "sequence-"+str(n),encode((seq+[None,None])[:n])
    for i,pos in enumerate((None,dict(line=1,column=0),dict(line=0,column=0),dict(line=4294967295,column=4294967295),[1,0],[],[1],[1,0,2],{},dict(line=1),dict(column=0),dict(line=1,column=0,x=0))):yield "position-"+str(i),encode(dict(base,generated_position=pos))
    numbers=('0','1','256','200000','4294967295','4294967296','9223372036854775807','9223372036854775808','18446744073709551615','18446744073709551616','-0','-1','-9223372036854775808','-9223372036854775809','1.0','1e0','1e309','0e999999999999999999999','1e-99999999999999999','01','1.','1e','+1','NaN')
    for name in ('offset','limit','line','column'):
        for i,value in enumerate(numbers):
            obj=dict(base,**{name:"NUMBER"}) if name in ('offset','limit') else dict(base,generated_position=dict(dict(line=1,column=0),**{name:"NUMBER"}))
            yield "number-"+name+"-"+str(i),encode(obj).replace(b'"NUMBER"',value.encode())
    for i,value in enumerate(('"\\u0000"','"\\u007f"','"\\u0080"','"\\u07ff"','"\\u0800"','"\\uD83D\\uDE42"','"\\uDBFF\\uDFFF"','"\\uD800"','"\\uDC00"','"\\uD800x"','"\\uD800\\u0000"','"\\u123"','"\\uQQQQ"','"\\x"','"raw\x01"','"unterminated')):
        for name in ('text','expected_analysis_sha256'):yield "unicode-"+name+"-"+str(i),encode(dict(base,**{name:"VALUE"})).replace(b'"VALUE"',value.encode())
    raw=encode(base)
    for i,value in enumerate((b'',b' ',b'null',b'true',b'0',b'"text"',b'{}',b'[]',b'{',b'[',b'{1:0}',b'{"text"}',b'{"text":',raw+b'null',raw+b' ',raw+b'\n\r\t',raw[:-1]+b',}',b'\xef\xbb\xbf'+raw,b'\xff',b'{"text":"\xff"}',raw+b'\xff',encode(seq)[:-1]+b',]',b'["x",]')):yield "raw-"+str(i),value
    for i,ch in enumerate(raw):
        if ch in b'{}:,' or (ch==34 and i%3==0):yield "delete-byte-"+str(i),raw[:i]+raw[i+1:]
    if large:
        for size in (8388607,8388608,8388609):yield "large-text-"+str(size),encode(dict(base,text="x"*size))
        yield "escaped-utf16-large",b'{"text":"'+b'\\uD83D\\uDE42'*262144+b'","collection":"summary","offset":0,"limit":64}'
        for size in ((64<<20)-1,64<<20):yield "raw-capacity-"+str(size),b' '*(size-len(raw))+raw
