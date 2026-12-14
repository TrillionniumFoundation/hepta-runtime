#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Deterministic original RawMap typed-admission boundary corpus (no native code)."""
import json
def compact(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))
def cases():
    rows = []
    def add(label, text, ok, code=None, depth=None, **extra):
        row = dict(case_id=f"typed-{len(rows):04d}", label=label, text=text, expected_ok=ok)
        if code is not None: row["expected_private_code"] = code
        if depth is not None: row["expected_typed_depth"] = depth
        row.update(extra); rows.append(row)
    add("minimal", '{"version":3}', True, depth=1)
    add("empty-leaf", '{"version":3,"mappings":""}', True, depth=1)
    all_fields = {"version":3,"file":"x.js","sourceRoot":"src/","sources":[None,"","a.ts"],
        "names":["","alpha"],"mappings":"AAAA","sourcesContent":[None,"","let x = 1;"],
        "ignoreList":[0,4294967296,18446744073709551615],"x_google_ignoreList":[1],
        "sections":[{"offset":{"line":0,"column":2},"map":{"version":2,"mappings":""},"url":"same-time"}]}
    add("all-ten-fields-semantic-checks-deferred", compact(all_fields), True, depth=4)
    add("reverse-object-field-order", compact(dict(reversed(list(all_fields.items())))), True, depth=4)
    for value in [0,1,3,4294967295]:
        add(f"version-valid-{value}", '{"version":'+str(value)+'}', True, depth=1)
    for value in ["-1","-0","3.0","3e0","4294967296","18446744073709551615","18446744073709551616","1e9999","true","null",'"3"']:
        add("version-invalid-"+value, '{"version":'+value+'}', False, 4)
    good = {"version":"3","file":'""',"sourceRoot":'""',"sources":"[]","names":"[]",
        "mappings":'""',"sourcesContent":"[]","ignoreList":"[]","x_google_ignoreList":"[]","sections":"[]"}
    for field, value in good.items():
        prefix = "" if field == "version" else '"version":3,'
        add("known-field-"+field, "{"+prefix+compact(field)+":"+value+"}", True)
        add("known-duplicate-"+field, "{"+prefix+compact(field)+":"+value+","+compact(field)+":null}", False, 5)
        escaped = '"\\u%04x%s"' % (ord(field[0]), field[1:])
        add("escaped-known-key-"+field, "{"+prefix+escaped+":"+value+"}", True)
        add("duplicate-before-colon-"+field, "{"+prefix+compact(field)+":"+value+","+escaped+" BROKEN", False, 5)
        if field != "version":
            add("option-null-"+field, '{"version":3,'+compact(field)+":null}", True)
            add("option-null-duplicate-"+field, '{"version":3,'+compact(field)+":null,"+compact(field)+":null}", False, 5)
    for field in ["file","sourceRoot","mappings"]:
        for value in ["false","0","[]","{}"]:
            add(field+"-wrong-string-"+value, '{"version":3,'+compact(field)+":"+value+"}", False, 2)
    for field in ["sources","sourcesContent"]:
        for i,value in enumerate([[],[None],[""],[None,"a","",None,"\u2603"]]):
            add(field+f"-nullable-strings-{i}", compact({"version":3,field:value}), True)
        for value in ["[0]","[true]","[{}]","[[]]",'[null,"ok",false]']:
            add(field+"-bad-element-"+value, '{"version":3,'+compact(field)+":"+value+"}", False, 2)
    for field in ["sources","sourcesContent","names","ignoreList","x_google_ignoreList","sections"]:
        for value in ['""',"0","true","{}"]:
            add(field+"-bad-array-"+value, '{"version":3,'+compact(field)+":"+value+"}", False, 2)
    for i, value in enumerate([[],[""],["a","\u2603","\U0001f642"]]):
        add(f"names-valid-{i}", compact({"version":3,"names":value}), True)
    for value in ["[null]","[0]","[true]","[{}]","[[]]"]:
        add("names-bad-"+value,'{"version":3,"names":'+value+"}",False,2)
    for field in ["ignoreList","x_google_ignoreList"]:
        for value in [0,1,4294967295,4294967296,9223372036854775808,18446744073709551615]:
            add(field+"-usize-"+str(value), '{"version":3,'+compact(field)+":["+str(value)+"]}", True)
        for value in ["-1","-0","0.0","0e0","18446744073709551616","1e9999","null","true",'"1"']:
            add(field+"-usize-bad-"+value, '{"version":3,'+compact(field)+":["+value+"]}", False, 4)
    for label, value in [
        ("float-overflow","1e9999"),("negative-float-overflow","-1e9999"),
        ("lone-surrogate",'"\\ud800"'),("nested-lone-surrogate-key",'{"\\ud800":"\\udfff"}'),
        ("huge-exponent","1e999999999999999999999999999999999999"),
        ("private-raw-value-name",'{"$serde_json::private::RawValue":"not interpreted"}'),
        ("long-integer","9"*5000)]:
        add("ignored-"+label, '{"version":3,"unknown":'+value+"}", True, depth=1)
    add("unknown-repeat", '{"version":3,"x":0,"x":1,"x":null}', True, depth=1)
    for label,text,code in [
        ("typed-high-surrogate",'{"version":3,"file":"\\ud800"}',3),
        ("typed-low-surrogate",'{"version":3,"file":"\\udfff"}',3),
        ("typed-broken-pair",'{"version":3,"file":"\\ud800x"}',3),
        ("outer-unknown-key-lone-surrogate",'{"version":3,"\\ud800":null}',3),
        ("typed-bad-escape",'{"version":3,"file":"\\q"}',3),
        ("ignored-bad-escape",'{"version":3,"x":"\\q"}',1),
        ("ignored-leading-zero",'{"version":3,"x":01}',1),
        ("ignored-nan",'{"version":3,"x":NaN}',1),
        ("ignored-array-trailing",'{"version":3,"x":[1,]}',1),
        ("ignored-object-trailing",'{"version":3,"x":{"a":1,}}',1),
        ("missing-version","{}",6)]:
        add(label,text,False,code)
    for label,value in [("empty",""),("ascii","abc"),("nul","a\x00b"),("controls","\t\r\n\b\f"),
        ("unicode","中文\U0001f642é"),("long-typed-string","x"*16385)]:
        add("string-"+label, compact({"version":3,"file":value}),True,depth=1)
    add("literal-utf8", '{"version":3,"file":"中文🙂é"}',True,depth=1)
    add("escaped-surrogate-pair",'{"version":3,"file":"\\ud83d\\ude42"}',True,depth=1)
    add("escaped-recognized-key",'{"\\u0076ersion":3}',True,depth=1)
    add("long-unknown-key", compact({"version":3,"q"*4096:[]}),True,depth=1)
    sequence=[3,None,None,None,None,"",None,None,None,None]
    for count in range(11):
        add(f"rawmap-sequence-length-{count}",compact(sequence[:count]),count==10, None if count==10 else 7,depth=1)
    add("rawmap-sequence-extra",compact(sequence+[None]),False,7)
    sections=[
        ("object-offset-object",{"offset":{"line":0,"column":0}},True,None),
        ("object-offset-sequence",{"offset":[1,2]},True,None),
        ("full-section-sequence",[[1,2],None,None],True,None),
        ("section-sequence-0",[],False,7),
        ("section-sequence-1",[[0,0]],False,7),
        ("section-sequence-2",[[0,0],None],False,7),
        ("section-sequence-4",[[0,0],None,None,None],False,7),
        ("section-missing-offset",{"url":None},False,6),
        ("section-null-offset",{"offset":None},False,2),
        ("offset-sequence-0",{"offset":[]},False,7),
        ("offset-sequence-1",{"offset":[0]},False,7),
        ("offset-sequence-3",{"offset":[0,0,0]},False,7),
        ("offset-missing-line",{"offset":{"column":0}},False,6),
        ("offset-missing-column",{"offset":{"line":0}},False,6),
        ("offset-line-overflow",{"offset":{"line":4294967296,"column":0}},False,4),
        ("offset-line-minus-zero",{"offset":{"line":-1,"column":0}},False,4),
        ("section-map-present",{"offset":[0,0],"map":{"version":3}},True,None),
        ("section-map-rawmap-sequence",{"offset":[0,0],"map":sequence},True,None),
        ("section-map-bad-type",{"offset":[0,0],"map":0},False,2),
        ("section-url-bad-type",{"offset":[0,0],"url":0},False,2),
    ]
    for label,value,ok,code in sections:
        add(label,compact({"version":3,"sections":[value]}),ok,code)
    add("nested-offset-duplicate-before-colon",'{"version":3,"sections":[{"offset":{"line":0,"line" BROKEN',False,5)
    add("nested-map-null-duplicate-before-colon",'{"version":3,"sections":[{"offset":[0,0],"map":null,"map" BROKEN',False,5)
    for label,text in [
        ("empty",""),("whitespace"," \r\n\t"),("root-null","null"),("root-number","3"),
        ("root-string",'"x"'),("trailing-comma",'{"version":3,}'),
        ("trailing-data",'{"version":3} null'),("missing-colon",'{"version" 3}'),
        ("missing-comma",'{"version":3 "file":null}'),("truncated",'{"version":3'),
        ("empty-unknown-value",'{"version":3,"x":}'),("bad-bom",'\ufeff{"version":3}')]:
        add("syntax-"+label,text,False)
    def chain(levels,leaf,arrays=False):
        result=leaf
        for _ in range(levels):
            result=('[3,null,null,null,null,null,null,null,null,[[[0,0],'+result+',null]]]'
                if arrays else '{"version":3,"sections":[{"offset":[0,0],"map":'+result+'}]}')
        return result
    for arrays in [False,True]:
        label="seq" if arrays else "obj"
        for levels in [1,8,9,40,41,42]:
            add(f"depth-{label}-{1+3*levels}",chain(levels,'{"version":3}',arrays),True,depth=1+3*levels)
        add(f"depth-{label}-128",chain(42,'{"version":3,"names":[]}',arrays),False,8,depth=127)
        add(f"depth-{label}-129-declared",chain(42,'{"version":3,"sections":[{}]}',arrays),False,8,depth=127)
        add(f"depth-{label}-130",chain(43,'{"version":3}',arrays),False,8,depth=127)
    for depth in [127,128,129,512,2000]:
        add(f"ignored-depth-{depth}",'{"version":3,"x":'+"["*depth+"null"+"]"*depth+"}",True,depth=1)
    add("option-null-no-container",'{"version":3,"names":null}',True,depth=1)
    add("option-present-container",'{"version":3,"names":[]}',True,depth=2)
    add("nullable-duplicate-before-invalid-string",'{"version":3,"file":null,"file":"\\ud800"}',False,5)
    add("semantic-version-sections-leaf-deferred",'{"version":2,"mappings":"AAAA","sources":[null],"sections":[{"offset":[0,0],"map":null,"url":null}]}',True)
    assert len({r["case_id"] for r in rows})==len(rows)
    return rows
if __name__=="__main__":
    for row in cases(): print(json.dumps(row,ensure_ascii=True,separators=(",",":")))

