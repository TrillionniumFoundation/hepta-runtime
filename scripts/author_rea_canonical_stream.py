# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author HIA streaming REA canonicalization over the actual owned Value arena."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,stat,subprocess,sys
sys.dont_write_bytecode=True
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
def main():
    ap=argparse.ArgumentParser()
    for name in ("runtime","hepta","output"):ap.add_argument("--"+name,type=Path,required=True)
    ap.add_argument("--reference-runtime",type=Path)
    a=ap.parse_args();root=a.runtime.resolve(strict=True);reference=(a.reference_runtime or root).resolve(strict=True)
    assert subprocess.check_output(["git","rev-parse","HEAD"],cwd=a.hepta,text=True).strip()=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
    paths={"author":Path(__file__),"body":Path(__file__).with_name("rea_canonical_stream_source.py.txt"),"original":reference/"native/rea_value_finish.hepta","original_composition":reference/"native/rea_value_finish.composition.json","support":reference/"authoring/public_publication_v1/source_support.py"}
    def read(p):
        s=p.lstat();assert stat.S_ISREG(s.st_mode)and s.st_nlink==1 and p.resolve()==p
        return p.read_bytes()
    captured={k:read(p)for k,p in paths.items()}
    assert SHA(captured["original"])=="683ef5bb4a4db08292106778056446a82d33797a5b65ffec890d4a849622c0dd"
    assert SHA(captured["original_composition"])=="cb7fde78aef43cf19621598c09e56fa2044e20b2c5493e0770dfbf58a7a12213"
    assert SHA(captured["support"])=="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
    spec=importlib.util.spec_from_file_location("_canonical_source_support",paths["support"]);support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
    constants={k:int.from_bytes(v.encode(),"little")for k,v in {"REQUEST":"HRCAVQ01","RESPONSE":"HRCAVR01","CANSTATE":"HRCAVW01","STATE":"HRAVDW01","NUMBER_REPLY":"HRJSCR01"}.items()}
    constants.update(ARENA=77824,NODE=96,CHUNK=65536,INVALID=4294967295,CAPACITY=4294967294)
    aliases=json.loads(captured["original_composition"])["aliases"]
    raw,names,proof=support.compile_delta(api,captured["original"],aliases,captured["body"].decode(),constants,"runtime_rea_canonical_stream")
    assert set(proof["generated_functions"])&{f"f{i}"for i in range(24)}=={"f0","f6","f7","f8","f19","f20"}
    assert {"f18","f21","f22","f23"}<=set(proof["retained_exact_functions"])
    proof.update(schema="hepta.runtime.rea-canonical-stream-composition.v1",aliases=names,constants=constants,
        input_files={k:{"path":str(paths[k]),"bytes":len(v),"sha256":SHA(v)}for k,v in captured.items()},
        canonical_depth_limit=128,key_order="lexicographic UTF-16 code units",
        numbers="actual bound HRJSCR01 continuation; original owned number nodes remain byte exact",
        semantic_projection="fifteen original root fields and subject digest/format/architecture; subject must be admitted by the original contract successor before use",
        original_value_nodes_removed=False,original_value_numeric_spans_changed=False,
        maximum_external_chunk=65536,native_executed=False,public_qualified=False,whole_runtime_qualified=False)
    assert all(read(paths[k])==v for k,v in captured.items())
    a.output.mkdir(mode=0o700,exist_ok=False)
    (a.output/"rea_canonical_stream.hepta").write_bytes(raw)
    (a.output/"composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    for k,v in captured.items():(a.output/("input-"+k)).write_bytes(v)
    assert all(read(paths[k])==v for k,v in captured.items())
    print(json.dumps({"source_bytes":len(raw),"source_sha256":SHA(raw),"functions":proof["functions"],"operations":proof["operations"],"blocks":proof["blocks"],"retained_exact":len(proof["retained_exact_functions"]),"native_executed":False}),flush=True)
if __name__=="__main__":main()
