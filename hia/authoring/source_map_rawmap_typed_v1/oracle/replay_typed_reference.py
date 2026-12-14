#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fresh original Rust RawMap observations against independently frozen VM results."""
import argparse, hashlib, json, struct, subprocess, sys, time
from pathlib import Path
def need(value, message):
    if not value: raise ValueError(message)
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
def file_pin(path):
    digest=hashlib.sha256(); size=0
    with path.open("rb") as source:
        for part in iter(lambda:source.read(1048576),b""):
            digest.update(part); size+=len(part)
    return {"bytes":size,"sha256":digest.hexdigest()}
def encoded(value):
    return (json.dumps(value,ensure_ascii=True,sort_keys=True,indent=2)+"\n").encode()
def jsonl(rows):
    return b"".join((json.dumps(row,ensure_ascii=True,separators=(",",":"))+"\n").encode() for row in rows)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use python -I -B")
    parser=argparse.ArgumentParser()
    for name in ("build","vm","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args(); need(not args.output.exists(),"separate fresh output required")
    build_raw=(args.build/"BUILD.json").read_bytes()
    need(pin(build_raw)=={"bytes":5227,"sha256":"8b51957ebd58af6b25a145bebc622500ff0a3476046482d341fc6349c287c6f6"},"original build receipt changed")
    build=json.loads(build_raw)
    need(build["status"]=="BUILT" and build["original_commit"]=="8da8ca25a59c186c155d9456ae17bd3836e53dd5","original build identity")
    need(build["original_types_and_functions_unchanged"] is True and build["runtime_hia_native_executed"] is False,"typed original observer scope")
    binary=Path(build["binary_path"])
    need(file_pin(binary)==build["binary"]=={"bytes":37286432,"sha256":"81f0e1e59fb73572829d9e30d9e54506ade77ac8d5e963e4c476d0068329cb6a"},"original binary changed")
    for name,expected in build["original_sources"].items():
        need(file_pin(args.build/"original"/name)==expected,"captured original source changed: "+name)
    captured={name:(args.vm/name).read_bytes() for name in ("cases.jsonl","results.jsonl","QUALIFICATION.json")}
    need(pin(captured["cases.jsonl"])=={"bytes":103133,"sha256":"d4824dd94b3153a6c9a28a38cb116f7bcd99fbc4ddb280094baedf907d928d1a"},"VM cases changed")
    need(pin(captured["results.jsonl"])=={"bytes":360154,"sha256":"abca164b03890eb31078d4c42cc2b3ac8827a08ee50dc3090733cf387b30dbb5"},"actual VM results changed")
    qualification=json.loads(captured["QUALIFICATION.json"])
    need(qualification["status"]=="PASS" and qualification["results"]==pin(captured["results.jsonl"]) and qualification["cases"]==pin(captured["cases.jsonl"]),"VM qualification identity")
    need(qualification["complete_arena_bytes_compared"] is True and qualification["original_rust_compared"] is False,"independent complete VM observation required")
    cases=[json.loads(line) for line in captured["cases.jsonl"].splitlines()]
    vm_rows=[json.loads(line) for line in captured["results.jsonl"].splitlines()]
    need(len(cases)==271 and len(vm_rows)==289,"complete source corpus required")
    need(len({row["case_id"] for row in cases})==len(cases) and len({row["case_id"] for row in vm_rows})==len(vm_rows),"unique case identities")
    by_id={row["case_id"]:row for row in vm_rows}
    for case in cases:
        observed=by_id[case["case_id"]]; text=case["text"].encode("utf-8")
        request=b"HSMRJ001"+struct.pack("<3Q",1,len(text),0)+text
        need(observed["input"]==pin(request),"actual VM request differs: "+case["case_id"])
        need(observed["passed"] is True and observed["status"] in (0,1),"private failure is not typed refusal")
        need(observed["status"]!=0 or "normalized" in observed,"accepted VM arena observation missing")
    rust_input=jsonl({"text":case["text"]} for case in cases)
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/"original-requests.jsonl").write_bytes(rust_input)
    started=time.monotonic()
    process=subprocess.run([str(binary)],input=rust_input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=args.output,timeout=90)
    elapsed=time.monotonic()-started
    (args.output/"original-stdout.jsonl").write_bytes(process.stdout)
    (args.output/"original-stderr.txt").write_bytes(process.stderr)
    receipt={"command":[str(binary)],"cwd":str(args.output),"exit_code":process.returncode,"seconds":elapsed,"stdin":pin(rust_input),"stdout":pin(process.stdout),"stderr":pin(process.stderr),"timeout_seconds":90}
    (args.output/"original-process.json").write_bytes(encoded(receipt))
    need(process.returncode==0,"original Rust failed; full output retained")
    originals=[json.loads(line) for line in process.stdout.splitlines()]
    need(len(originals)==len(cases),"one Rust response per actual case")
    comparisons=[]; original_rows=[]; failures=[]
    counts={"typed_cases":len(cases),"accept_matches":0,"reject_matches":0,"normalized_value_matches":0,"expectation_disagreements":0,"private_controls_excluded":len(vm_rows)-len(cases)}
    for case,original in zip(cases,originals):
        observed=by_id[case["case_id"]]
        need(type(original.get("ok")) is bool,"original response has no typed result")
        accepted=observed["status"]==0; matches=accepted==original["ok"]
        values_match=(observed.get("normalized")==original.get("value")) if accepted and original["ok"] else None
        matched=matches and values_match is not False
        expected_agrees=case["expected_ok"]==original["ok"]
        if not expected_agrees:counts["expectation_disagreements"]+=1
        if matched:
            if accepted:counts["accept_matches"]+=1; counts["normalized_value_matches"]+=1
            else:counts["reject_matches"]+=1
        else:failures.append(case["case_id"])
        original_rows.append({"case_id":case["case_id"],"label":case["label"],"result":original})
        comparison={"case_id":case["case_id"],"label":case["label"],"actual_vm_input":observed["input"],"vm_accepted":accepted,"rust_accepted":original["ok"],"admission_match":matches,"normalized_value_match":values_match,"fixture_expectation_agrees_with_actual_rust":expected_agrees,"passed":matched}
        if not original["ok"]:
            comparison["rust_error"]={key:original[key] for key in ("error","error_category","line","column")}
            comparison["vm_private_error_code"]=observed["error_code"]
        comparisons.append(comparison)
    (args.output/"original-results.jsonl").write_bytes(jsonl(original_rows))
    (args.output/"comparisons.jsonl").write_bytes(jsonl(comparisons))
    need(file_pin(binary)==build["binary"],"original binary changed during observation")
    need((args.build/"BUILD.json").read_bytes()==build_raw,"original build receipt changed during observation")
    for name,raw in captured.items():need((args.vm/name).read_bytes()==raw,"VM evidence changed during observation: "+name)
    for name,expected in build["original_sources"].items():need(file_pin(args.build/"original"/name)==expected,"original source changed during observation: "+name)
    names=("original-requests.jsonl","original-stdout.jsonl","original-stderr.txt","original-process.json","original-results.jsonl","comparisons.jsonl")
    report={"schema":"hepta.runtime.source-map-rawmap-typed.original-vm-comparison.v1","status":"PASS" if not failures else "FAIL","counts":counts,"failed_cases":failures,
        "binary":build["binary"],"original_commit":build["original_commit"],"original_dependency_count":build["original_dependency_count"],
        "original_rust_reexecuted":True,"vm_actually_reexecuted_by_this_comparison":False,"actual_vm_results_and_request_bytes_bound":True,"vm_full_arena_observations_retained":True,
        "integer_comparison":"Python exact integers; no IEEE-754 conversion","typed_error_text_equivalent":False,"private_protocol_controls_are_rust_rejections":False,
        "native_hia_compiled":False,"native_hia_executed":False,"full_8MiB_positive_materialization_tested":False,"theoretical_maximum_arena_65N_tested":False,
        "public_route_registered":False,"whole_runtime_qualified":False,"prior_vm_qualification":pin(captured["QUALIFICATION.json"]),"prior_vm_actual_results":pin(captured["results.jsonl"]),
        "corpus":pin(captured["cases.jsonl"]),"build_receipt":pin(build_raw),"driver":file_pin(Path(__file__)),"rust_process":receipt,"artifacts":{name:file_pin(args.output/name) for name in names}}
    (args.output/"COMPARISON.json").write_bytes(encoded(report))
    print(json.dumps(report,sort_keys=True),flush=True)
    return int(bool(failures))
if __name__=="__main__":raise SystemExit(main())
