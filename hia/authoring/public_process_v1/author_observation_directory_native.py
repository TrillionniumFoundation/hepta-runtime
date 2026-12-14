#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind directory preparation to the actual shared statx mkdir HIA owner."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX="authoring/public_process_v1/"
REFERENCES={
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    PREFIX+"author_observation_directory.py":"2b1d770adc456f7bd5921b6c7818a7135100375fd3646776331c0a9e3cb65254",
    PREFIX+"observation_directory.pseudo":"03004050c771f004dd821e5491cb908c3f2b6c7b1e8a86a4c539d7c430d7a4d6",
}
CHANGES=(
    (b"cache>2",b"cache!=0"),
    (b"        put(w,at+16,get(w,64))\n",b"        put(w,at+16,0)\n"),
    (b"    # The serial statx observation is retained separately from the public\n"
     b"    # diagnostic. It is not a replacement for installed process cache custody.\n",
     b"    # The native mkdir borrows the unique process anchor; this response\n"
     b"    # contains no caller-supplied cache snapshot or reset capability.\n"),
)

def identity(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def project(original):
    current=original
    for old,new in CHANGES:
        assert current.count(old)==1 and new not in current
        current=current.replace(old,new)
    inverse=current
    for old,new in reversed(CHANGES):
        assert inverse.count(new)==1
        inverse=inverse.replace(new,old)
    assert inverse==original
    return current

def derive(runtime,hepta):
    originals={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in originals.items():assert identity(raw)["sha256"]==REFERENCES[name],name
    own=Path(__file__).read_bytes();pseudo=HERE/"observation_directory_native.pseudo"
    authored=pseudo.read_bytes()
    original_pseudo=originals[PREFIX+"observation_directory.pseudo"]
    assert authored==project(original_pseudo)
    name="authoring/public_publication_v1/source_support.py"
    support=ModuleType("observation_directory_native_author_support");support.__file__=str(runtime/name)
    exec(compile(originals[name],str(runtime/name),"exec"),support.__dict__)
    api=support.tools(hepta)
    baseline=json.loads(originals["native/extract_body_adapter_composition.json"])
    original=originals["native/extract_body_adapter.hepta"]
    support.require(support.identity(original)==baseline["source"],"Continuation composition differs")
    renamed,changes=support.renamed(api,original,{"HEXACA01":"PJODA001"},
        "runtime_observation_directory_native_adapter_import")
    inherited=("load","get","put","child","region","region_capacity","reserve","request_grow","pending_grow","admit_growth")
    roots={alias:baseline["aliases"][alias] for alias in inherited}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FIRST_ERROR=0xffff0000,ACTION=256)
    constants.update({key:support.WORD(value) for key,value in {
        "REQUEST":"PJODQ001","STATE":"PJODS001","ACK":"PJODA001","MESSAGE":"HRCFGM01",
        "MKDIR_REQUEST":"PJAUMQ01","MKDIR_RESPONSE":"PJAUMR01",
        "ERRNO_REQUEST":"HMDERQ01","ERRNO_RESPONSE":"HMDERR01",
    }.items()})
    text=b"file name contained an unexpected NUL byte";constants["NUL_TEXT_LENGTH"]=len(text)
    emitter=["def emit_nul(o:mutbuf) -> u64:"]
    emitter.extend(f"    store(o,{offset},{byte})" for offset,byte in enumerate(text,32))
    emitter.append("    return 0")
    raw,aliases,proof=support.compile_new(api,renamed,roots,
        authored.decode()+"\n"+"\n".join(emitter)+"\n",constants,"runtime_public_process_observation_directory_native_v1")
    children={"0":PREFIX+"staged/public_process_observation_audit_mkdir_v1.hepta",
              "1":"native/public_process_original_errno_v1.hepta"}
    child_sources={role:{path:identity((runtime/path).read_bytes())} for role,path in children.items()}
    proof.update(schema="hepta.runtime.public-process.observation-directory-native-author.v1",
        author=identity(own),pseudo=identity(authored),references=REFERENCES,aliases=aliases,
        action_magic_changes=changes,child_sources=child_sources,
        original_pseudo=identity(original_pseudo),whole_original_pseudo_inverse_exact=True,
        changes=[dict(before=identity(a),after=identity(b)) for a,b in CHANGES],
        trusts_installed_directory_path_only=True,caller_cache_field_must_be_zero=True,
        mkdir_borrows_single_process_anchor=True,creates_or_resets_statx_cell=False,
        public_route_qualified=False,installed_process_anchor_qualified=False)
    assert all((runtime/name).read_bytes()==value for name,value in originals.items())
    assert pseudo.read_bytes()==authored and Path(__file__).read_bytes()==own
    assert all(identity((runtime/path).read_bytes())==expected for row in child_sources.values() for path,expected in row.items())
    return raw,support.ENCODE(proof)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    args=p.parse_args();args.output.mkdir(parents=True)
    raw,proof=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    path=args.output/"public_process_observation_directory_native_v1"
    path.with_suffix(".hepta").write_bytes(raw)
    path.with_name(path.name+"_composition.json").write_bytes(proof)

if __name__=="__main__":main()
