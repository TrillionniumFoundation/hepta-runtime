# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create a new text-only proposal release; never edit installed files or maps."""
import argparse, hashlib, json, os, stat
from pathlib import Path

def digest(raw):
    return hashlib.sha256(raw).hexdigest()
def read(path, expected):
    if path.is_symlink() or path.resolve()!=path:
        raise ValueError("patch_input_symlink")
    raw=path.read_bytes()
    if len(raw)!=expected["bytes"] or digest(raw)!=expected["sha256"]:
        raise ValueError("patch_input_identity")
    return raw
def write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(raw);f.flush();os.fsync(fd)
    finally:
        os.close(fd)
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--originals",required=True)
    p.add_argument("--destination",required=True)
    p.add_argument("--spec-sha256",required=True)
    a=p.parse_args()
    here=Path(__file__).resolve().parent
    specraw=(here/"PATCH_SPEC.json").read_bytes()
    if digest(specraw)!=a.spec_sha256:
        raise ValueError("patch_spec_identity")
    spec=json.loads(specraw)
    source=Path(a.originals);out=Path(a.destination)
    if (not source.is_absolute() or source.resolve()!=source
            or not out.is_absolute() or out.resolve()!=out
            or source==out or source in out.parents or out in source.parents):
        raise ValueError("patch_isolated_paths")
    outputs={}
    for item in spec["files"]:
        raw=read(source/item["name"],{"bytes":item["original_bytes"],
                                      "sha256":item["original_sha256"]})
        text=raw.decode("utf-8")
        for change in item.get("replacements",[]):
            if text.count(change["old"])!=1:
                raise ValueError("patch_anchor_"+change["id"])
            text=text.replace(change["old"],change["replacement"],1)
        text=item.get("prefix","")+text
        raw=text.encode()
        if len(raw)!=item["result_bytes"] or digest(raw)!=item["result_sha256"]:
            raise ValueError("patch_result_identity")
        outputs[item["name"]]=raw
    for name,rec in spec["new_modules"].items():
        if name in outputs or "/" in name:
            raise ValueError("patch_new_module_name")
        outputs[name]=read(here/name,rec)
    out.mkdir(mode=0o700,exist_ok=False)
    for name,raw in outputs.items():
        write(out/name,raw)
    manifest={"schema":"colab-isolated-generated-source-v1",
        "status":"TEXT_ONLY_NO_IMPORT_OR_DEPLOY",
        "spec_sha256":a.spec_sha256,
        "files":{n:{"bytes":len(r),"sha256":digest(r)} for n,r in outputs.items()},
        "default_entry_or_release_map_modified":False,
        "actual_dispatcher_bound":spec["current_dispatcher_bound"],
        "operator_release_selection_not_performed":True}
    raw=json.dumps(manifest,sort_keys=True,indent=2).encode()+b"\n"
    write(out/"GENERATED_MANIFEST.json",raw)
    fd=os.open(out,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    print(json.dumps({"files":len(outputs),"manifest_bytes":len(raw),
                      "manifest_sha256":digest(raw),"deployed":False},sort_keys=True))
if __name__=="__main__":
    main()

