"""Byte binding only; no model/reference arithmetic or compiler import."""
from pathlib import Path
from io_support import need, parse, pin_read, sha, stable_read

def check_closure(p,root):
    need(p["execution_key"]=="wsp601614-quantized13452-native-policy-transfer-20261220-v1","one frozen scientific key")
    counts={};total=0
    for group in ("driver_files","preparation_sources","retained_files","input_files"):
        seen=set()
        for item in p[group]:
            need(item["path"] not in seen,"duplicate pinned path");seen.add(item["path"])
            raw=pin_read(root,item,32<<20);total+=len(raw)
        counts[group]=len(seen)
    binding_raw=pin_read(root,p["data_binding"],131072);binding=parse(binding_raw)
    need(binding["passed"] is True and binding["key"]==p["execution_key"],"successful exact binding")
    need(binding["input_files"]==p["input_files"] and binding["source_reads"]==p["original_sources"],"complete binding closure")
    need(binding["batches"]==p["batches"],"seven unchanged serialized inputs")
    for name in ("expected_actions","expected_scores","expected_masks"):
        need(p[name]==binding[name] and p[name] in p["input_files"],"unchanged complete expectation: "+name)
    for batch in p["batches"]:
        need(batch["head_wire"] in p["input_files"],"every fixed batch in input closure")
    for pin in p["original_sources"]:
        path=Path(pin["path"])
        need(path.is_absolute() and path.resolve()==path,"absolute original source")
        raw=stable_read(path,32<<20)
        need((len(raw),sha(raw))==(pin["bytes"],pin["sha256"]),"original source unchanged")
        total+=len(raw)
    for name,pin in p["host_files"].items():
        raw=stable_read(pin["path"],32<<20)
        need((len(raw),sha(raw))==(pin["bytes"],pin["sha256"]),"host file unchanged: "+name);total+=len(raw)
    need(p["kernels"]["head"]["sha256"]=="a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d","original qualified head")
    need(p["kernels"]["argmax"]["sha256"]=="d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24","original qualified argmax")
    for role in ("head","argmax"):
        need(p["kernels"][role] in p["retained_files"],"kernel in complete retained closure")
    need(binding["model_sha256"]=="57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156","preselected complete quantized model")
    return {"groups":counts,"original_sources":len(p["original_sources"]),"host_files":len(p["host_files"]),
            "data_binding_sha256":sha(binding_raw),"bytes_verified":total,"all_verified":True,
            "compiler_or_model_imports":0}
