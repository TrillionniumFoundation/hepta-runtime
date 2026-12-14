#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Raw-text admission fixtures; the semantic reference is the original Rust."""
import json
import random

def fixtures():
    cases=[]
    def add(label,text,source_start=0,name_start=0,prior=0,vm=True,code=None,field=None,match=None):
        cases.append(dict(label=label,text=text,source_start=source_start,name_start=name_start,
                          prior_indexed_lines=prior,vm=vm,code=code,field=field,match=match))
    def obj(label,content,**kw):
        add(label,json.dumps(content,ensure_ascii=False,separators=(",",":")),**kw)
    minimal={"version":3,"mappings":""}
    obj("minimal",minimal)
    obj("null-optionals",{**minimal,"file":None,"sourceRoot":None,"sources":None,"names":None,
        "sourcesContent":None,"ignoreList":None,"x_google_ignoreList":None,"sections":None})
    obj("empty-optionals",{**minimal,"file":"","sourceRoot":"","sources":[],"names":[],
        "sourcesContent":[],"ignoreList":[],"x_google_ignoreList":[]})
    obj("source-null-empty",{**minimal,"sources":[None,"","x"],"names":["","name"],
        "sourcesContent":[None,"","x\r\n😀\u2028z"],"sourceRoot":"https://example.invalid/../",
        "ignoreList":[2,2,0],"file":"bundle.js"})
    obj("prefix-indexes",{**minimal,"sources":["a",None],"names":["zero","one"],
        "sourcesContent":["\r\n","😀"]},source_start=11,name_start=21,prior=95)
    add("escapes",r'{"version":3,"fi\u006ce":"a\"\\\/\b\f\n\r\t\u0000","sourceRoot":"\uD83D\uDE00","sources":["\uD834\uDD1E",null],"names":["雪"],"sourcesContent":["a\r\nb\rc\nd\u2028e\u2029😀",""],"mappings":"\u0041\u0041\u0041\u0041"}')
    for index,text in enumerate(["","\r\n","\r","\n","\u2028","\u2029","😀","a\r\nb\n","a\0b","\r\r\n\n","\u2028\u2029","👨‍👩‍👧‍👦"]):
        obj("line-metric-"+str(index),{**minimal,"sources":["s"],"sourcesContent":[text]})
    for field in ["file","sourceRoot","sources","names","sourcesContent","ignoreList","x_google_ignoreList","sections","mappings"]:
        obj("nullable-"+field,{**minimal,field:None})
    for field,value in [("version",None),("version",True),("version","3"),("version",[]),("version",{}),
                        ("file",0),("sourceRoot",False),("mappings",[""]),("sources","a"),
                        ("names",{}),("sourcesContent",False),("ignoreList",""),("x_google_ignoreList",{}),("sections",False)]:
        obj("wrong-type-"+field+"-"+type(value).__name__,{**minimal,field:value})
    for field,values in [("sources",[False]),("sources",[0]),("sources",[{}]),("sources",[[]]),
                         ("names",[None]),("names",[2]),("sourcesContent",[False]),
                         ("sourcesContent",[{}]),("ignoreList",[None]),("ignoreList",[True]),
                         ("ignoreList",["0"]),("x_google_ignoreList",[{}])]:
        obj("array-item-"+field+"-"+type(values[0]).__name__,{**minimal,field:values})
    fields=["version","file","sourceRoot","sources","names","mappings","sourcesContent","ignoreList","x_google_ignoreList","sections"]
    for i,field in enumerate(fields,1):
        first="3" if field=="version" else "null"
        lead="" if field=="version" else '"version":3,'
        add("duplicate-"+field,'{'+lead+json.dumps(field)+':'+first+','+json.dumps(field)+':broken}',code=19,field=i,match="duplicate field")
    add("duplicate-before-colon",'{"version":3,"version" broken}',code=19,field=1,match="duplicate field")
    add("escaped-duplicate",r'{"version":3,"vers\u0069on":4,"mappings":""}',code=19,field=1)
    add("unknown-duplicate",r'{"version":3,"x":1,"x":"\uD800","mappings":""}')
    for label,value in [("null","null"),("bool","false"),("float","-0.03e+99"),("huge-int","9"*400),
                        ("huge-exponent","1e999999999999999999999"),("negative-huge","-1e99999999999"),
                        ("lone-high",r'"\uD800"'),("lone-low",r'"\uDC00"'),
                        ("object-key-surrogate",r'{"\uD800":{"\uDC00":1e9999}}'),
                        ("nested",'[{"a":[null,false,{},[]]}]')]:
        add("unknown-"+label,'{"version":3,"extension":'+value+',"mappings":""}')
    for level in [1,127,128,129,512,5000]:
        add("unknown-depth-"+str(level),'{"version":3,"extension":'+'['*level+'0'+']'*level+',"mappings":""}',vm=level<=129)
    for label,value in [("unclosed","[["),("trailing-comma","[0,]"),("object-trailing", '{"a":0,}'),
                        ("missing-colon",'{"a" 0}'),("missing-comma","[0 1]"),
                        ("invalid-escape",r'"\q"'),("invalid-hex",r'"\uGGGG"'),
                        ("bad-leading-zero","01"),("missing-exp","1e+"),("raw-control",'"a\nb"')]:
        add("unknown-bad-"+label,'{"version":3,"extension":'+value+',"mappings":""}')
    for field in ["file","sourceRoot","mappings"]:
        for label,escape in [("high",r"\uD800"),("low",r"\uDC00"),("high-high",r"\uD800\uD800"),
                             ("high-ascii",r"\uD800\u0061"),("bad-hex",r"\uXX00")]:
            add("known-"+field+"-"+label,'{"version":3,"mappings":"","'+field+'":"'+escape+'"}' if field!="mappings" else '{"version":3,"mappings":"'+escape+'"}')
    add("strict-key-surrogate",r'{"version":3,"\uD800":0,"mappings":""}')
    for label,text in [("empty",""),("space"," \r\n\t"),("null","null"),("true","true"),("number","3"),
                       ("string",'"x"'),("missing-version",'{"mappings":""}'),
                       ("missing-before-tail",'{"mappings":""} trailing'),
                       ("version-before-tail",'{"version":4,"mappings":""} trailing'),
                       ("bom",'\ufeff{"version":3,"mappings":""}'),
                       ("object-trailing",'{"version":3,"mappings":"",}'),
                       ("missing-close",'{"version":3,"mappings":""'),
                       ("missing-value",'{"version":3,"mappings":}'),
                       ("invalid-ident",'{"version":3,"file":nulX,"mappings":""}')]:
        add("syntax-"+label,text)
    sequence=[3,None,None,None,None,"",None,None,None,None]
    for n in [0,1,5,6,9,10]:
        add("sequence-length-"+str(n),json.dumps(sequence[:n]))
    add("sequence-extra",json.dumps(sequence+[None]))
    add("sequence-values",json.dumps([3,"f","root",[None,"s"],["n"],"AAAAA",["","😀"],[1],None,None],ensure_ascii=False))
    add("sequence-invalid-names",json.dumps([3,None,None,[],[None],"",None,None,None,None]))
    add("sequence-whitespace",json.dumps(sequence)+"\n")
    numeric=["0","1","3","4294967295","4294967296","18446744073709551615","18446744073709551616",
             "-0","-1","-9223372036854775808","-9223372036854775809","-18446744073709551615",
             "3.0","3e0","1e309","1e-99999","1e2147483647","1e2147483648","0e2147483648",
             "0.000e9999999999999999","1e+400","9"*400,"1.7976931348623157e308","1.7976931348623158e308",
             "1.7976931348623159e308","-1.7976931348623159e308","1e","1.","01","-01","+1","NaN","Infinity"]
    boundary=(1<<1024)-(1<<970)
    numeric += [str(boundary+d) for d in [-2,-1,0,1,2]]
    numeric += [str(boundary)+".0",str(boundary-1)+".999",str(boundary)+"e-1",str(boundary)+"e1"]
    for i,value in enumerate(numeric):
        add("version-number-"+str(i),'{"version":'+value+',"mappings":""}')
    for i,value in enumerate(["-0","-1","-9223372036854775809","18446744073709551615","18446744073709551616","1e400","0e99999999999"]):
        add("ignore-number-"+str(i),'{"version":3,"sources":["s"],"ignoreList":['+value+'],"mappings":""}')
    add("wrong-string-number-range",'{"version":3,"file":1e400,"mappings":""}',code=24,field=2,match="number out of range")
    obj("ignore-primary-empty",{**minimal,"ignoreList":[],"x_google_ignoreList":[18446744073709551615]})
    obj("ignore-primary-null",{**minimal,"ignoreList":None,"x_google_ignoreList":[0]})
    obj("ignore-google",{**minimal,"sources":["a","b"],"x_google_ignoreList":[1,1]})
    obj("ignore-bad-unselected-type",{**minimal,"ignoreList":[],"x_google_ignoreList":[False]},code=17,field=9)
    obj("ignore-unselected-many",{**minimal,"ignoreList":[],"x_google_ignoreList":[18446744073709551615]*16385},vm=False)
    for field in ["sources","names","sourcesContent","ignoreList"]:
        value="" if field in ("sources","names","sourcesContent") else 0
        for n in [16384,16385]:
            data={**minimal,field:[value]*n}
            if field=="ignoreList":data["sources"]=["s"]
            obj("quota-"+field+"-"+str(n),data,vm=False)
    for field in ["file","sourceRoot","sources","names"]:
        for size in [16384,16385]:
            value="a"*size
            obj("text-"+field+"-"+str(size),{**minimal,field:[value] if field in ("sources","names") else value},vm=False)
    obj("text-utf8-16384",{**minimal,"file":"😀"*4096},vm=False)
    obj("text-utf8-16388",{**minimal,"file":"😀"*4097},vm=False)
    add("text-escaped-positive",'{"version":3,"file":"'+r'\u0061'*16384+'","mappings":""}',vm=False)
    obj("prefix-source-positive",{**minimal,"sources":["a"]},source_start=16383)
    obj("prefix-source-negative",{**minimal,"sources":["a"]},source_start=16384)
    obj("prefix-name-positive",{**minimal,"names":["a"]},name_start=16383)
    obj("prefix-name-negative",{**minimal,"names":["a"]},name_start=16384)
    obj("content-prior-exact",{**minimal,"sources":["a"],"sourcesContent":[""]},prior=999999)
    obj("content-prior-over",{**minimal,"sources":["a"],"sourcesContent":[""]},prior=1000000)
    obj("content-null-at-limit",{**minimal,"sources":["a"],"sourcesContent":[None]},prior=1000000)
    obj("content-extra-at-limit",{**minimal,"sources":[],"sourcesContent":["\n"]},prior=1000000)
    obj("content-real-million",{**minimal,"sources":["a"],"sourcesContent":["\n"*999999]},vm=False)
    obj("content-real-million-over",{**minimal,"sources":["a"],"sourcesContent":["\n"*1000000]},vm=False)
    obj("content-extra-million",{**minimal,"sources":[],"sourcesContent":["\n"*1000000]},vm=False)
    obj("priority-version-file",{**minimal,"version":4,"file":"a"*16385},vm=False,code=64,field=1)
    obj("priority-file-root",{**minimal,"file":"a"*16385,"sourceRoot":"b"*16385},vm=False,code=65,field=2)
    obj("priority-quota-ignore",{**minimal,"sources":[None]*16385,"ignoreList":[99999]},vm=False,code=66,field=4)
    obj("priority-ignore-text",{**minimal,"sources":["a"*16385],"ignoreList":[1]},vm=False,code=67,field=8)
    obj("priority-source-content",{**minimal,"sources":["a"*16385],"sourcesContent":[""]},prior=1000000,vm=False,code=65,field=4)
    obj("priority-content-next-source",{**minimal,"sources":["a","b"*16385],"sourcesContent":[""]},prior=1000000,vm=False,code=68,field=7)
    obj("priority-name-mappings",{"version":3,"names":["a"*16385]},vm=False,code=65,field=5)
    add("priority-json-version",'{"version":4,"sources":[false],"mappings":""}',code=17,field=4)
    obj("indexed-empty",{"version":3,"sections":[]})
    obj("indexed-embedded",{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":minimal}]})
    text=json.dumps(minimal,separators=(",",":"))
    add("wire-eight-mib",text+" "*(8388608-len(text)),vm=False)
    add("wire-eight-mib-plus-one",text+" "*(8388609-len(text)),vm=False,code=70)
    rng=random.Random(0xCF09AD)
    alphabet=["a","",None,"雪","😀","\0","a\r\nb","\u2028"]
    for i in range(30):
        sources=[rng.choice(alphabet) for _ in range(rng.randrange(0,8))]
        contents=[rng.choice(alphabet) for _ in range(rng.randrange(0,10))]
        names=[rng.choice(["","n","😀","a\0b"]) for _ in range(rng.randrange(0,5))]
        ignored=[rng.randrange(len(sources)) for _ in range(rng.randrange(0,7))] if sources else []
        data={"version":3,"sources":sources,"sourcesContent":contents,"names":names,
              "mappings":"","sourceRoot":rng.choice(alphabet),"ignoreList":ignored}
        items=list(data.items());rng.shuffle(items)
        obj("seeded-declarations-"+str(i),dict(items),source_start=i%4,name_start=i%5,prior=i)
    for label,text in [
        ("duplicate-whitespace",'{ "version":3, "version" \t\r\n :broken }'),
        ("duplicate-close",'{ "version":3, "version"}'),
        ("duplicate-eof",'{ "version":3, "version"  '),
        ("sequence-trailing",json.dumps(sequence)[:-1]+", ]"),
        ("sequence-comma-eof",json.dumps(sequence)[:-1]+", "),
        ("sequence-extra-newlines",json.dumps(sequence)[:-1]+",\n null]"),
        ("known-raw-newline",'{"version":3,"file":"a\nb","mappings":""}'),
        ("known-raw-tab",'{"version":3,"file":"a\tb","mappings":""}'),
        ("unknown-raw-tab",'{"version":3,"x":"a\tb","mappings":""}'),
        ("unknown-raw-null",'{"version":3,"x":"a\0b","mappings":""}')]:
        add("position-"+label,text)
    # Original Rust classifies typed-array and incomplete-struct trailing commas
    # independently of an ignored extension array; retain all previous cases.
    for label,text in [
        ("typed-sources-trailing-comma", '{"version":3,"mappings":"","sources":["x",]}'),
        ("typed-names-trailing-comma", '{"version":3,"mappings":"","names":["n",]}'),
        ("typed-content-trailing-comma", '{"version":3,"mappings":"","sourcesContent":[null,]}'),
        ("typed-ignore-trailing-comma", '{"version":3,"mappings":"","ignoreList":[0,]}'),
        ("typed-google-ignore-trailing-comma", '{"version":3,"mappings":"","x_google_ignoreList":[0,]}'),
        ("short-struct-trailing-comma", '[3,]')]:
        add("v4-"+label,text,code=7)
    add("v4-ignored-extension-array-trailing-comma",
        '{"version":3,"mappings":"","x":[0,]}')
    assert len({c["label"] for c in cases})==len(cases)
    return cases
