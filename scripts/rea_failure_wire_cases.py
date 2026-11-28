# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed Failure::wire requests; expected results come only from the original Rust observer."""
from pathlib import Path
import argparse,copy,hashlib,json

def encode(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False)

def additional_cases():
    rows=[]
    def add(label,value):
        rows.append({"label":label,"request_json":encode({"op":"failure_wire","raw":value})})
    def raw(label,token):
        rows.append({"label":label,"request_json":'{"op":"failure_wire","raw":'+token+'}'})
    base={
      "code":"invalid_request","category":"input","message":"bad input","retryable":False,
      "remediation":{"action":"check-input"},"recovery":{"kind":"retry","operation":"inspect_elf_notes"},
      "details":{"operation":"inspect_elf_notes","issues":[{"path":["path"],"reason":"range","message":"bad",
                  "expected":"string","minimum":1,"maximum":536870912}]}}
    budget={
      "code":"resource_constraint","category":"budget","message":"too much","retryable":False,
      "remediation":{"action":"reduce"},
      "details":{"operation":"inspect_elf_notes","resource":"file-size","reason":"limit",
                 "reported_limits":{"max_file_bytes":67108864,"max_entries":32}}}
    response={
      "code":"resource_constraint","category":"budget","message":"too much","retryable":True,
      "remediation":{"action":"reduce"},
      "details":{"operation":"get_evidence_bundle","resource":"transport","reason":"limit",
                 "reported_limits":{"boundary":"mcp-response","default_receive_buffer_bytes":1048576,
                  "result_budget_bytes":524288,"max_string_code_units":536870888,
                  "response_bytes_at_least":1048577,"response_code_units_at_least":536870889,
                  "constraint":"text","evidence_id":"id",
                  "evidence_reference":{"kind":"evidence","evidence_id":"id"}}}}
    unsupported={
      "code":"unsupported_target","category":"target","message":"unsupported","retryable":False,
      "remediation":{"action":"change"},
      "details":{"operation":"inspect_analysis_view","path":"/target","reason":"view"}}
    profiles=[("input",base),("elf-budget",budget),("response-budget",response),("unsupported",unsupported)]
    def objects(value,path=()):
        if isinstance(value,dict):
            yield path
            for key,child in value.items():
                yield from objects(child,path+(key,))
        elif isinstance(value,list):
            for key,child in enumerate(value):
                yield from objects(child,path+(key,))
    def at(value,path):
        for key in path:value=value[key]
        return value
    for label,original in profiles:
        add(label,original)
        for path in list(objects(original)):
            for extra in("unknown","0","1","01","4294967294","4294967295","__proto__",""):
                value=copy.deepcopy(original);at(value,path)[extra]={"late":[1.0,-0.0,{"x":"retained"}]}
                add(label+"-unknown-"+repr(path)+"-"+extra,value)
            for key in list(at(original,path)):
                value=copy.deepcopy(original);del at(value,path)[key]
                add(label+"-missing-"+repr(path)+"-"+key,value)
        for key in original:
            for index,replacement in enumerate((None,False,0,1.0,"",[],{},[{}],{"nested":None})):
                value=copy.deepcopy(original);value[key]=replacement
                add(label+"-replace-"+key+"-"+str(index),value)
    for resource in("capacity","file-size","transport","other"):
        for operation in("inspect_elf_notes","get_evidence_bundle","inspect_analysis_view","other"):
            value=copy.deepcopy(response);value["details"]["operation"]=operation;value["details"]["resource"]=resource
            add("dispatch-"+resource+"-"+operation,value)
    for value in(None,False,True,[],{},[0,{"1":"a","01":"b","__proto__":3}],
                 {"error":{"code":"invalid_request"}},{"code":"invalid_request","details":[]},
                 {"code":"invalid_request","details":{"operation":"inspect_elf_notes","issues":[]}},
                 {"code":"invalid_request","details":{"operation":"inspect_elf_notes","issues":[1,None,True]}},
                 {"code":"invalid_request","details":{"operation":"inspect_elf_notes","issues":[{"path":[{}]}]}}):
        add("fallback-root-"+str(len(rows)),value)
    numbers=["0","-0","0.0","-0.0","1","1.0","-1","0.1","1e-6","1e-7","1e20","1e21",
        "9007199254740991","9007199254740992","9007199254740993",
        "18446744073709551615","18446744073709551616","-9223372036854775808",
        "5e-324","-5e-324","1e-400","-1e-400","1.7976931348623157e308","-1.7976931348623157e308",
        "1000000000000000100.0","0.9999999999999999","1.0000000000000002"]
    for index,number in enumerate(numbers):
        raw("fallback-number-"+str(index),number)
        text=encode(base).replace('"minimum":1,','"minimum":'+number+',')
        raw("ordered-number-"+str(index),text)
        raw("unknown-fallback-number-"+str(index),text[:-1]+',"unknown":null}')
    strings=["","text",'"\\/\b\f\n\r\t',"".join(chr(n)for n in range(32)),
        "\u2028\u2029\u0085\ufeff","\U0001f600","e\u0301","\u00e9","\U0010ffff"]
    for size in(8191,8192,8193,16383,16384,16385,65535,65536,65537):
        strings.extend(["a"*size,"\U0001f600"*(size//2)+("a"if size%2 else"")])
    for index,text in enumerate(strings):
        add("direct-string-"+str(index),text)
        value=copy.deepcopy(base);value["message"]=text;value["details"]["issues"][0]["message"]=text
        add("ordered-string-"+str(index),value)
        value["unknown"]=text;add("fallback-string-"+str(index),value)
    for depth in(1,2,3,15,31,63,95):
        value={"0":"a","01":"b","\U0001f600":1.0}
        for _ in range(depth):value=[value]
        add("deep-fallback-"+str(depth),value)
    raw("duplicate-object-members",'{"code":"ignored","code":"invalid_request","details":{"operation":"inspect_elf_notes","issues":[]},"message":"first","message":"last"}')
    raw("duplicate-unknown-last",'{"unknown":1,"unknown":2,"code":"invalid_request","details":{"operation":"inspect_elf_notes"}}')
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input-reference",required=True,type=Path)
    p.add_argument("--input-cases",required=True,type=Path)
    p.add_argument("--reference-sha256",required=True)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    reference=a.input_reference.read_bytes();cases_raw=a.input_cases.read_bytes()
    assert hashlib.sha256(reference).hexdigest()==a.reference_sha256
    assert len(cases_raw)==319843 and hashlib.sha256(cases_raw).hexdigest()=="2f3b97fb69f0fdd82cc627715969fe8fe59a2dfd511ada0cbc64a4860f650ceb"
    replies=[json.loads(line)for line in reference.split(b"\n")if line]
    input_rows=[json.loads(line)for line in cases_raw.split(b"\n")if line]
    assert len(replies)==len(input_rows)==902
    rows=[];mapping=[]
    for index,(reply,original)in enumerate(zip(replies,input_rows)):
        if "error"in reply:
            assert set(reply)=={"error","wire"}
            rows.append({"label":"original-input-"+str(index)+":"+original["label"],
              "request_json":encode({"op":"failure_wire","raw":reply["error"]}),
              "original_input_ordinal":index,"original_wire":reply["wire"]})
            mapping.append({"input_ordinal":index,"wire_ordinal":len(rows)-1})
        else:
            assert set(reply)=={"ok"};mapping.append({"input_ordinal":index,"wire_ordinal":None,"reason":"original Input success"})
    baseline=len(rows);rows.extend(additional_cases())
    for index,row in enumerate(rows):row["ordinal"]=index
    payload=b"".join(encode(row).encode()+b"\n"for row in rows)
    request=b"".join(row["request_json"].encode()+b"\n"for row in rows)
    (a.output/"cases.jsonl").write_bytes(payload);(a.output/"original.stdin").write_bytes(request)
    (a.output/"original-input-mapping.json").write_text(encode(mapping)+"\n")
    report={"schema":"hepta.runtime.rea-failure-wire-case-plan.v1","cases":len(rows),"original_input_cases":902,
      "original_failure_rows":baseline,"additional":len(rows)-baseline,
      "original_input_reference_sha256":a.reference_sha256,
      "case_bytes":len(payload),"case_sha256":hashlib.sha256(payload).hexdigest(),
      "stdin_bytes":len(request),"stdin_sha256":hashlib.sha256(request).hexdigest(),
      "semantic_python_oracle":False,"expected_results":"actual original fullcrate Failure(raw).wire only",
      "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
    (a.output/"manifest.json").write_text(encode(report)+"\n");print(encode(report),flush=True)

if __name__=="__main__":
    main()
