#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Indexed raw JSON fixtures; only the unchanged original Rust is a semantic oracle."""
import json
import random

def fixtures():
    cases=[]
    def add(label,text,vm=True,code=None,match=None):
        cases.append({"label":label,"text":text,"vm":vm,"code":code,"match":match})
    def obj(label,value,**kw):
        add(label,json.dumps(value,ensure_ascii=False,separators=(",",":")),**kw)
    def leaf(mappings="",**kw):return {"version":3,"mappings":mappings,**kw}
    def section(value=None,line=0,column=0,**kw):
        result={"offset":{"line":line,"column":column}}
        if value is not None:result["map"]=value
        result.update(kw);return result
    def index(children,**kw):return {"version":3,"sections":children,**kw}
    def nested(value,depth):
        for _ in range(depth):value=index([section(value)])
        return value
    obj("indexed-empty",index([]))
    obj("indexed-empty-file",index([],file=""))
    obj("indexed-one-empty",index([section(leaf())],file="bundle.js"))
    obj("indexed-one-unmapped",index([section(leaf("A"),4,11)]))
    obj("indexed-rich",index([section(leaf("AAAAA,EAAAC;ACAA",sources=["",None],
        sourcesContent=["a\r\n😀\u2028z",""],names=["snow雪","emoji😀"],sourceRoot="https://example.invalid/../",ignoreList=[1,1]),2,7),
        section(leaf("AAAA",sources=["next"],sourcesContent=[None],names=[]),5,0)],file="bundle\0.js"))
    obj("indexed-leaf-local-indexes",index([section(leaf("AAAAA",sources=["same"],names=["same"],sourcesContent=[""]),0,0),
        section(leaf("AAAAA",sources=["same"],names=["same"],sourcesContent=[""]),1,0)]))
    for depth in (1,2,7,8,9,10,41,42,43):
        obj("indexed-depth-"+str(depth),nested(leaf("A"),depth),vm=depth<10,code=71 if 9<=depth<=42 else None)
    obj("depth-nine-version-first",nested({"version":4,"mappings":""},9),code=64)
    obj("typed-depth-leaf-array",nested(leaf(sources=[]),42),vm=False,code=25)
    obj("typed-depth-empty-index",nested(index([]),42),vm=False,code=25)
    obj("typed-depth-offset-boundary",nested(leaf(),41),vm=False)
    for value in (None,False,0,"x",{},[]):
        obj("section-item-"+type(value).__name__,index([value]))
    for value in (None,False,0,"x",[],{},{"line":0},{"column":0},{"line":0,"column":0}):
        obj("offset-shape-"+str(len(cases)),index([{"offset":value,"map":leaf()}]))
    for field in ("line","column"):
        for value in (None,True,-1,-0.0,1.0,1e300,"0",[],{},4294967296):
            obj("offset-type-"+field+"-"+str(len(cases)),index([{"offset":{"line":0,"column":0,field:value},"map":leaf()}]))
    for child in ({},{"url":""},{"map":leaf()},{"offset":{"line":0,"column":0}},
                  {"offset":{"line":0,"column":0},"map":None},
                  {"offset":{"line":0,"column":0},"map":False},
                  {"offset":{"line":0,"column":0},"map":[]},
                  {"offset":{"line":0,"column":0},"map":{}},
                  {"offset":{"line":0,"column":0},"map":leaf(),"url":False}):
        obj("section-fields-"+str(len(cases)),index([child]))
    for field,first in (("offset",'{"line":0,"column":0}'),("map","null"),("url","null")):
        body='"offset":{"line":0,"column":0},' if field!="offset" else ""
        add("duplicate-section-"+field,'{"version":3,"sections":[{'+body+json.dumps(field)+':'+first+','+json.dumps(field)+':broken}]}',code=19)
    for field in ("line","column"):
        add("duplicate-offset-"+field,'{"version":3,"sections":[{"offset":{"line":0,"column":0,'+json.dumps(field)+':broken},"map":{"version":3,"mappings":""}}]}',code=19)
    add("duplicate-section-before-colon",'{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":null,"map" broken}]}',code=19)
    add("section-known-surrogate",r'{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"mappings":""},"url":"\uD800"}]}')
    add("section-ignored-surrogate",r'{"version":3,"sections":[{"offset":{"line":0,"column":0,"extra":{"\uD800":"\uDC00"}},"map":{"version":3,"mappings":""},"extra":"\uD800"}]}')
    add("nested-json-before-version",'{"version":4,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"names":[null]}}]}',code=17)
    add("late-known-json-before-depth",json.dumps(nested(leaf(),9))[:-1]+',"names":[null]}',code=17)
    add("unknown-depth-in-offset",'{"version":3,"sections":[{"offset":{"line":0,"column":0,"unknown":'+'['*5000+'0'+']'*5000+'},"map":{"version":3,"mappings":""}}]}',vm=False)
    seq_leaf=[3,None,None,None,None,"A",None,None,None,None]
    obj("all-struct-sequences",[3,None,None,None,None,None,None,None,None,[[[0,5],seq_leaf,None]]])
    for offset in ([],[0],[0,0,0]):
        obj("offset-sequence-"+str(len(offset)),index([{"offset":offset,"map":leaf()}]))
    for child in ([],[[0,0]],[[0,0],seq_leaf],[[0,0],seq_leaf,None,None]):
        obj("section-sequence-"+str(len(child)),index([child]))
    obj("sequence-null-offset",index([[None,seq_leaf,None]]))
    for text in (
        '{"version":3,"sections":[{"offset":{"line":0,"column":0,},"map":{"version":3,"mappings":""}}]}',
        '{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"mappings":""},}]}',
        '{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"mappings":""}},]}',
        '{"version":3,"sections":[{"offset":[0,0,],"map":{"version":3,"mappings":""}}]}',
        '{"version":3,"sections":[[[0,0],{"version":3,"mappings":""},null,]]}',
        '{"version":3,"sections":[{"offset":{"line":0},"map":{"version":3,"mappings":""}}]}',
        '{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"mappings":""}}]}',
        '{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{}}]}',
        '{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["x"],"mappings":"A"},"url":null,"x":[1,]}]}',
        '[3,null,null,null,null,null,null,null,null,[[[0,0],[3,null,null,null,null,"",null,null,null,null],null]]] ',
    ):add("indexed-raw-syntax-"+str(len(cases)),text)
    for field,values in (("mappings",[""]),("sources",[[]]),("names",[[]]),("sourceRoot",[""]),
                         ("sourcesContent",[[]]),("ignoreList",[[]]),("x_google_ignoreList",[[]])):
        obj("mixed-"+field,index([] ,**{field:values[0]}),code=72)
        obj("mixed-null-"+field,index([],**{field:None}))
    obj("version-before-mixed",index([],mappings="",file="x"*16385)|{"version":2},vm=False,code=64)
    obj("file-before-mixed",index([],mappings="",file="x"*16385),vm=False,code=65)
    obj("root-before-mixed",index([],sourceRoot="x"*16385),vm=False,code=65)
    obj("mixed-before-section-count",index([section(leaf())]*257,mappings=""),vm=False,code=72)
    obj("section-count-before-url",index([section(None,url="")]*257),vm=False,code=73)
    obj("url-before-missing-map",index([section(None,url="")]),code=74)
    obj("url-before-child-version",index([section({"version":1},url="")]),code=74)
    obj("missing-map-before-offset",index([section(None,4294967295)]),code=75)
    obj("line-reserved-before-child-version",index([section({"version":1},4294967295)]),code=77)
    obj("nested-line-overflow",index([section(index([section(leaf(),2)]),4294967294)]),code=76)
    obj("nested-line-reserved",index([section(index([section(leaf(),1)]),4294967294)]),code=77)
    obj("nested-column-overflow",index([section(index([section(leaf(),0,4294967295)]),0,1)]),code=78)
    obj("nested-column-reset",index([section(index([section(leaf("A"),1,4294967295)]),2,9)]))
    obj("nested-column-add",index([section(index([section(leaf("A;A"),0,7)]),2,9)]))
    obj("last-representable-line",index([section(leaf("A"),4294967294,0)]))
    obj("last-representable-column",index([section(leaf("A"),0,4294967295)]))
    obj("unordered-empty-sections",index([section(leaf(),1),section(leaf(),0)]),code=79)
    obj("coincident-empty-sections",index([section(leaf()),section(index([]))]),code=79)
    obj("overlap-before-child-version",index([section(leaf("U")),section({"version":1},0,5)]),code=79)
    obj("overlap-maximum-not-last",index([section(leaf("K,H")),section(leaf("A"),0,5)]),code=79)
    obj("nonoverlap-maximum-not-last",index([section(leaf("K,H")),section(leaf("A"),0,6)]))
    obj("empty-children-retain-max",index([section(leaf("U")),section(index([]),0,11),section(leaf(),0,12),section(leaf("A"),0,13)]))
    obj("nested-recorded-overlap",index([section(index([section(leaf(";A"),1)])),section(leaf("A"),2,0)]),code=79)
    obj("overlap-url-priority",index([section(leaf("U")),section(None,0,0,url="")]),code=74)
    obj("overlap-missing-map-priority",index([section(leaf("U")),section(None,0,0)]),code=75)
    obj("section-count-256",index([section(leaf("A"),i) for i in range(256)]),vm=False)
    obj("section-count-257",index([section(leaf(),i) for i in range(257)]),vm=False,code=73)
    obj("global-sections-256",index([section(index([section(leaf(),i) for i in range(255)]))]),vm=False)
    obj("global-sections-257",index([section(index([section(leaf(),i) for i in range(256)]))]),vm=False,code=73)
    obj("prefix-retention-proof",index([section(index([section(leaf())]))]+[section(leaf(),i+1) for i in range(255)]),vm=False,code=73)
    bad_children=[section(leaf(),i) for i in range(257)];bad_children[-1]["offset"]["line"]=None
    obj("json-before-section-quota",index(bad_children),vm=False,code=17)
    for count in (16384,16385):
        n=count//2
        obj("global-source-count-"+str(count),index([section(leaf(sources=[""]*n)),section(leaf(sources=[None]*(count-n)),1)]),vm=False,code=66 if count>16384 else None)
        obj("global-name-count-"+str(count),index([section(leaf(names=[""]*n)),section(leaf(names=[""]*(count-n)),1)]),vm=False,code=66 if count>16384 else None)
    for lines in (1000000,1000001):
        obj("global-embedded-lines-"+str(lines),index([section(leaf(sources=["a"],sourcesContent=["\n"*499999])),section(leaf(sources=["b"],sourcesContent=["\n"*(lines-500001)]),1)]),vm=False,code=68 if lines>1000000 else None)
    for count in (200000,200001):
        first=count//2;second=count-first
        obj("global-mapping-count-"+str(count),index([section(leaf(",".join(["A"]*first))),section(leaf(",".join(["A"]*second)),1)]),vm=False,code=145 if count>200000 else None)
    for lines in (1000000,1000001):
        obj("mapping-lines-"+str(lines),index([section(leaf(";"*(lines-1)))]),vm=False,code=146 if lines>1000000 else None)
    mapping_errors={1:"@",2:"g",3:"ggggggE",4:"ggggggg",5:"AAAAAA",6:"AA",7:"B",11:"ABAA",12:"AABA",13:"AAAB",14:"ACAA",15:"AAAAB",16:"AAAAC"}
    for code,encoded in mapping_errors.items():
        obj("vlq-error-"+str(code),index([section(leaf(encoded,sources=["x"],names=["n"]))]),code=128+code)
    obj("vlq-line-overflow",index([section(leaf(";;A"),4294967294)]),code=136)
    obj("vlq-line-reserved",index([section(leaf(";A"),4294967294)]),code=137)
    obj("vlq-column-overflow",index([section(leaf("C"),0,4294967295)]),code=138)
    obj("mapping-before-later-content",index([section(leaf("@")),section(leaf(sources=["a"],sourcesContent=["\n"*1000000]),1)]),vm=False,code=129)
    rng=random.Random(39520261214)
    for seed in range(36):
        children=[]
        for i in range(1+rng.randrange(6)):
            value=leaf("AAAAA,CAAA;A",sources=[rng.choice(["","雪","😀",None])],names=["name"+str(i)],
                       sourcesContent=[rng.choice([None,"","a\r\n😀","\u2028\u2029"])],
                       sourceRoot=rng.choice([None,"","../root"]),ignoreList=rng.choice([[],[0],[0,0]]))
            if seed%5==0:value=index([section(value,1,rng.randrange(5))])
            children.append(section(value,20*i,rng.randrange(6)))
        root=index(children,file=rng.choice([None,"","bundle.js"]))
        obj("random-indexed-"+str(seed),root)
    for field,value in (("sources",'"x"'),("names",'"n"'),("sourcesContent",'null'),("ignoreList",'0'),("x_google_ignoreList",'0')):
        add("known-array-trailing-"+field,'{"version":3,"mappings":"",'+json.dumps(field)+':['+value+',]}',code=7)
    for text in ('[3,]','{"version":3,"sections":[{"offset":[0,],"map":{"version":3,"mappings":""}}]}',
                 '{"version":3,"sections":[[[0,0],{"version":3,"mappings":""},]]}'):
        add("typed-sequence-trailing-"+str(len(cases)),text,code=7)
    return cases
