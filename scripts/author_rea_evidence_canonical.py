# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author a selected analysis-profile projection without copying or reparenting Values."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,stat,subprocess,sys
sys.dont_write_bytecode=True
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
    ap=argparse.ArgumentParser()
    for n in ("hepta","runtime","reference-runtime","output"):ap.add_argument("--"+n,type=Path,required=True)
    a=ap.parse_args();r=a.runtime.resolve(strict=True);ref=a.reference_runtime.resolve(strict=True)
    assert subprocess.check_output(["git","rev-parse","HEAD"],cwd=a.hepta,text=True).strip()=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
    paths={"author":Path(__file__),"body":Path(__file__).with_name("rea_evidence_canonical_source.py.txt"),"canonical":r/"native/rea_canonical_stream.hepta","composition":r/"native/rea_canonical_stream_composition.json","support":ref/"authoring/public_publication_v1/source_support.py"}
    def read(p):
        s=p.lstat();assert stat.S_ISREG(s.st_mode)and s.st_nlink==1 and p.resolve()==p
        return p.read_bytes()
    captured={k:read(p)for k,p in paths.items()}
    assert SHA(captured["canonical"])=="795abbdd9736b8a18a7df67918ec6ed094b45ade9d434cebb89f1cd982ef7b6c"
    assert SHA(captured["support"])=="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
    spec=importlib.util.spec_from_file_location("_original_canonical_support",paths["support"]);support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(a.hepta);original=json.loads(captured["composition"])
    raw,names,proof=support.compile_delta(api,captured["canonical"],original["aliases"],captured["body"].decode(),original["constants"],"runtime_rea_evidence_canonical")
    assert set(proof["generated_functions"])&set(original["aliases"].values())=={original["aliases"][n]for n in ("entry","after_node","visible")}
    assert original["aliases"]["sort_step"]in proof["retained_exact_functions"]
    assert original["aliases"]["string_step"]in proof["retained_exact_functions"]
    proof.update(schema="hepta.runtime.rea-evidence-canonical-composition.v1",aliases=names,constants=original["constants"],input_files={k:{"path":str(paths[k]),"bytes":len(v),"sha256":SHA(v)}for k,v in captured.items()},scope="mode 0 original generic, mode 1 original semantic, new mode 2 selected profile provider/parameters; actual Value nodes retained without reparenting",native_executed=False,public_qualified=False,whole_runtime_qualified=False)
    a.output.mkdir(mode=0o700,exist_ok=False);(a.output/"rea_evidence_canonical.hepta").write_bytes(raw);(a.output/"composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    for k,v in captured.items():(a.output/("input-"+k)).write_bytes(v)
    assert all(read(paths[k])==v for k,v in captured.items())
    print(json.dumps({"source_bytes":len(raw),"source_sha256":SHA(raw),"functions":proof["functions"],"operations":proof["operations"],"blocks":proof["blocks"],"retained_exact":len(proof["retained_exact_functions"]),"native_executed":False},sort_keys=True))
if __name__=="__main__":main()
