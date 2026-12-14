#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Input data only; all expected report bytes come from unchanged original Rust."""
import hashlib,json,subprocess
ALPHABET="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
def encode(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":")).encode()
def vlq(value):
    x=abs(value)*2+int(value<0)
    assert x<=0xffffffff
    out=""
    while True:
        d=x&31;x>>=5
        out+=ALPHABET[d|(32 if x else 0)]
        if not x:return out
def mappings(records):
    prev=[0]*5;out=[]
    for row in records:
        fields=[]
        for i,v in enumerate(row):
            fields.append(vlq(v-prev[i]));prev[i]=v
        out.append("".join(fields))
    return ",".join(out)
def leaf(mapping="",**fields):
    return {"version":3,"mappings":mapping,**fields}
def indexed(sections,**fields):
    return {"version":3,"sections":sections,**fields}
def section(value,line=0,column=0):
    return {"offset":{"line":line,"column":column},"map":value}
def vectors(oracle,output):
    result=[]
    def add(label,value,collection="summary",offset=0,limit=256,position=None):
        result.append((label,value if isinstance(value,bytes) else encode(value),collection,offset,limit,position))
    add("minimal",indexed([]))
    add("root-regular",leaf(""))
    add("root-regular-named",leaf("AAAAA",sources=["x"],names=["n"],sourcesContent=["😀"]))
    add("empty-child-index",indexed([section(indexed([]))]))
    add("two-empty-leaves",indexed([section(leaf(""),0,4),section(leaf(""),2,7)]))
    special=''.join(chr(i) for i in range(32))+'"\\/<>é😀\u2028\u2029'
    first=leaf(mappings([[4,0,0,0,0],[1,1,0,1,1],[1,2,0,1,2]]),
        file="leaf-file",sourceRoot="first/"+special,
        sources=[None,"",special],names=[special,"","名字😀"],
        sourcesContent=[None,"","😀\r\nx\rY\n\u2028Z\u2029"],ignoreList=[2,2])
    second=leaf("AAAAA,CAAC;AACA",sourceRoot="second/",sources=["a.ts"],names=["second-name"],
        sourcesContent=["ab\ncd"],x_google_ignoreList=[0])
    complex_map=indexed([section(first,1,3),section(indexed([section(second,0,5),section(leaf("A"),3,8)]),4,7)],file=special)
    for collection in ("summary","sources","names","mappings"):
        add("complex-"+collection,complex_map,collection,position={"line":5,"column":12})
    add("complex-source-page",complex_map,"sources",2,1)
    add("complex-source-end",complex_map,"sources",4,1)
    add("complex-name-page",complex_map,"names",2,1)
    add("complex-mapping-page",complex_map,"mappings",2,2,{"line":4,"column":0})
    add("complex-no-recorded",complex_map,position={"line":1,"column":0xffffffff})
    add("complex-query-coincident",complex_map,position={"line":2,"column":4})
    add("complex-query-later-line",complex_map,position={"line":99,"column":0})
    add("all-unmapped",indexed([section(leaf("I,F,A"),3,5)]),"mappings",position={"line":4,"column":6})
    empty=leaf("AAAA,CAAC",sources=[None],sourcesContent=[""],sourceRoot="")
    add("empty-content",indexed([section(empty,0,0)]),"mappings",position={"line":1,"column":1})
    absent=leaf("AAAA",sources=["no-content"],sourceRoot=None)
    add("absent-content",indexed([section(absent,2,4)]),"sources")
    points=[(0,0),(0,1),(0,2),(0,3),(1,0),(1,1),(1,2),(2,1),(3,0),(4,1),(5,0),(5,1),(99,0)]
    utf=leaf(mappings([[i,0,l,c] for i,(l,c) in enumerate(points)]),sources=["x"],
        sourcesContent=["😀\r\nx\rY\n\u2028Z\u2029"])
    add("utf16-boundaries",indexed([section(utf,9,3)]),"mappings",position={"line":10,"column":0xffffffff})
    shared=leaf("AAAA,CCAA",sources=["a","b"],sourcesContent=["\r\n😀","\r\n😀"])
    add("shared-content",indexed([section(shared)]),"sources")
    add("ignore-precedence",indexed([section(leaf("AAAA",sources=["x"],ignoreList=[],x_google_ignoreList=[999]))]),"mappings")
    high=leaf("A")
    add("max-generated-line-column",indexed([section(high,0xfffffffe,0xffffffff)]),"mappings",
        position={"line":0xffffffff,"column":0xffffffff})
    add("offset-column-discard-next-line",indexed([section(leaf(";A"),0xfffffffd,0xffffffff)]),"mappings",
        position={"line":0xffffffff,"column":0})
    deep=leaf("AAAAA",sources=["deep"],names=["deep-name"],sourcesContent=[""],sourceRoot="deep/")
    for _ in range(8):deep=indexed([section(deep,0,1)])
    add("depth-eight",deep,"mappings",position={"line":1,"column":8})
    sections=[section(leaf("AAAAA",sources=[None],names=[str(i)]),i,0) for i in range(256)]
    add("sections-256",indexed(sections),"mappings",255,1,{"line":256,"column":0})
    add("sources-16384",indexed([section(leaf("",sources=[None]*16384))]),"sources",16383,1)
    add("names-16384",indexed([section(leaf("",names=[""]*16384))]),"names",16383,1)
    add("mappings-200000",indexed([section(leaf(",".join(["A"]*200000)),5,3)]),"mappings",199999,1)
    add("embedded-lines-million",indexed([section(leaf("AAAA",sources=["million"],sourcesContent=["\n"*999999]))]),"sources")
    crowded=indexed([section(leaf(",".join(["A"]*257)),2,7)])
    add("query-256",indexed([section(leaf(",".join(["A"]*256)),2,7)]),"mappings",position={"line":3,"column":7})
    add("query-257",crowded,"mappings",position={"line":3,"column":7})
    add("offset-before-query-257",crowded,"names",1,1,{"line":3,"column":7})
    oversized=indexed([section(leaf(",".join(["AAAA"]*257),sources=["s"*16384],sourceRoot="r"*16384))])
    add("query-before-response",oversized,"mappings",position={"line":1,"column":0})
    add("offset-before-response",oversized,"mappings",258,1)
    add("offset-outside-selected",indexed([]),"names",1,1)
    calibration=output/"quota-calibration";calibration.mkdir()
    value=indexed([section(leaf("",names=["x"*16384]*63))],file="")
    req={"op":"report","request":{"text":encode(value).decode(),"expected_analysis_sha256":None,
        "collection":"names","offset":0,"limit":256,"generated_position":None}}
    raw_req=encode(req)+b"\n"
    child=subprocess.run([str(oracle)],input=raw_req,capture_output=True,timeout=30)
    (calibration/"request.jsonl").write_bytes(raw_req)
    (calibration/"stdout.jsonl").write_bytes(child.stdout)
    (calibration/"stderr.log").write_bytes(child.stderr)
    assert child.returncode==0 and json.loads(child.stdout)["ok"]
    raw=child.stdout.rstrip(b"\r\n");prefix=b'{"ok":true,"report":'
    assert raw.startswith(prefix) and raw.endswith(b"}")
    raw=raw[len(prefix):-1]
    padding=1048576-len(raw)
    assert 1<=padding<=16383
    (calibration/"CALIBRATION.json").write_text(json.dumps({
        "original_report_bytes":len(raw),"stdout_sha256":hashlib.sha256(child.stdout).hexdigest(),
        "request_sha256":hashlib.sha256(raw_req).hexdigest(),
        "ascii_file_bytes_for_exact_limit":padding,"test_data_only":True},indent=2)+"\n")
    for delta in (-1,0,1):
        x=dict(value);x["file"]="p"*(padding+delta)
        add({-1:"response-minus-one",0:"response-exact",1:"response-plus-one"}[delta],x,"names")
    bare=encode(indexed([]))
    add("map-eight-mib",bare+b" "*((8<<20)-len(bare)))
    return result
