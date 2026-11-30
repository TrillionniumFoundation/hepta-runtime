# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the distinct bounded UniqueJson policy over the existing owned Value arena."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,stat,subprocess,sys
sys.dont_write_bytecode=True
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
    ap=argparse.ArgumentParser()
    for n in ("runtime","reference-runtime","hepta","output"):ap.add_argument("--"+n,type=Path,required=True)
    a=ap.parse_args();r=a.runtime.resolve(strict=True);ref=a.reference_runtime.resolve(strict=True)
    assert subprocess.check_output(["git","rev-parse","HEAD"],cwd=a.hepta,text=True).strip()=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
    paths={"author":Path(__file__),"body":Path(__file__).with_name("rea_unique_json_source.py.txt"),"original":ref/"native/rea_value_decode.hepta","composition":ref/"native/rea_value_decode.composition.json","original_pseudo":ref/"authoring/rea_value_stream_v1/decode.pseudo","support":ref/"authoring/public_publication_v1/source_support.py"}
    def read(p):
        st=p.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1 and p.resolve()==p
        return p.read_bytes()
    captured={k:read(p)for k,p in paths.items()}
    assert SHA(captured["original"])=="7149d4eec320169e985a17f6e9c78f09832a401b178a1afee0df256cd28400e9"
    assert SHA(captured["original_pseudo"])=="f586e3f615771c217876ca849b07999e2a15c8799857b0804f28cda12ec2f34b"
    assert SHA(captured["support"])=="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
    spec=importlib.util.spec_from_file_location("_unique_source_support",paths["support"]);support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(a.hepta);original=json.loads(captured["composition"]);constants=dict(original["constants"])
    constants.update(REQUEST=int.from_bytes(b"HRAUDQ01","little"),RESPONSE=int.from_bytes(b"HRAUDR01","little"),MAX_REPLY=8388608)
    raw,names,proof=support.compile_delta(api,captured["original"],original["aliases"],captured["body"].decode(),constants,"runtime_rea_unique_json")
    changed={original["aliases"][n]for n in("entry","publish","raw_value","key_scalar","value_done")}
    assert set(proof["generated_functions"])&set(original["aliases"].values())==changed
    proof.update(schema="hepta.runtime.rea-unique-json-composition.v1",aliases=names,constants=constants,input_files={k:{"path":str(paths[k]),"bytes":len(v),"sha256":SHA(v)}for k,v in captured.items()},scope="distinct original UniqueJson parser; duplicate detection after complete value using AVL key index; no Value RawValue special interpretation; 8 MiB external limit",ordinary_value_node_layout_compatible=True,auxiliary_object_index_root_offset=56,auxiliary_member_index_offsets=[80,88],duplicate_error_code=106,internal_arena_error_code=107,duplicate_key_span_state_offsets=[464,472],maximum_external_bytes=8388608,native_executed=False,public_qualified=False,whole_runtime_qualified=False)
    a.output.mkdir(mode=0o700,exist_ok=False);(a.output/"rea_unique_json.hepta").write_bytes(raw);(a.output/"composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    for k,v in captured.items():(a.output/("input-"+k)).write_bytes(v)
    assert all(read(paths[k])==v for k,v in captured.items())
    print(json.dumps({"source_bytes":len(raw),"source_sha256":SHA(raw),"functions":proof["functions"],"operations":proof["operations"],"blocks":proof["blocks"],"retained_exact_functions":len(proof["retained_exact_functions"]),"native_executed":False},sort_keys=True))
if __name__=="__main__":main()
