#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the full original direct system/Python status continuation."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX="public_process_observation_legacy_status_owner_v1"
OLD_STATUS="f1b6779d60063d88e428fd50a80d04b844d17cd69f8fd07e36f0057f10d1ef3c"
OLD_READ="ced1e56a119f2143230d18db14096fbc9e3c2fcbaac6a564ef0302d1e9555c91"
P="authoring/public_process_v1/"

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def loaded(name,path,raw):
    module=ModuleType(name);module.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),module.__dict__)
    return module

def derive(runtime,hepta,rust_std,status_source,read_source,helper_source):
    runtime,hepta,rust_std,status_source,read_source,helper_source=(Path(p).resolve(strict=True) for p in
        (runtime,hepta,rust_std,status_source,read_source,helper_source))
    previous={}
    for name,root,filename,digest in (
        ("status",status_source,"author_observation_status_owner.py",OLD_STATUS),
        ("read",read_source,"author_observation_legacy_read_owner.py",OLD_READ)):
        path=root/filename;raw=path.read_bytes();assert pin(raw)["sha256"]==digest
        module=loaded("legacy_status_previous_"+name,path,raw)
        previous[name]=(module,module.capture(path))
        assert previous[name][1][0]==raw
    status=previous["status"][0];read=previous["read"][0]
    author=status.capture(Path(__file__))
    projection_path=HERE/"observation_legacy_status_owner_projection.py"
    projection_raw=status.capture(projection_path)
    projection=loaded("legacy_status_owner_projection",projection_path,projection_raw[0])
    old_owner=status.capture(status_source/"observation_status_owner.pseudo")
    old_transport=status.capture(read_source/"observation_legacy_read_owner.pseudo")
    pseudo=status.capture(HERE/"observation_legacy_status_owner.pseudo")
    derived,inverse=projection.owner(old_owner[0],old_transport[0]);assert derived==pseudo[0]
    required=dict(status.REFERENCES)
    for name,digest in read.REFERENCES.items():
        assert name not in required or required[name]==digest
        required[name]=digest
    required.update({
        P+"staged/public_process_observation_params_v1.hepta":"0897d404a4085dde52020f72d333fd6c771aae3ac55c22559e486c9d18a31a77",
        P+"staged/public_process_observation_binding_v1.hepta":"210cce5d05f43b9b5b29264ab808b46ef16f902f21e4668e54c0cfcd9ec2c485"})
    originals={n:status.capture(runtime/n) for n in required}
    assert {n:pin(v[0])["sha256"] for n,v in originals.items()}==required
    standard_pins=dict(status.STANDARD)
    standard_pins["io/error.rs"]="2b819a8de1ded4b90133bb8d72e3187b849513fad324ed800e32d1eb831b3c82"
    standard={n:status.capture(rust_std/n) for n in standard_pins}
    assert {n:pin(v[0])["sha256"] for n,v in standard.items()}==standard_pins
    helper_pins={
        "observation_legacy_status_helpers.pseudo":"432b831086975dd195512673b870d1b7cbd2063d803050ebaa1952a66dbfdc9d",
        "observation_legacy_status_helpers_native_bridge.h":"29701b4b84e16e9fd3a6a80d42aa082491d3b69e518f629603c99ad0572cf51c",
        "observation_legacy_status_helpers_native.c":"dba505ecbf9a747c8d26c66b6b381f9f4d4c8be18bf4906d9501ee3911ead61e"}
    helpers={n:status.capture(helper_source/n) for n in helper_pins}
    assert {n:pin(v[0])["sha256"] for n,v in helpers.items()}==helper_pins
    extras=(b"missing HIA wire image",b"HIA wire image must be absolute",b"missing HIA wire digest",
            b"HIA helper source must be a regular file",b"invalid HIA wire image identity",
            b"failed to write whole buffer")
    for literal in extras[:5]:assert literal in originals["src/mcp/hia_wire_candidate.rs"][0]
    assert extras[5] in standard["io/error.rs"][0]
    status.ERRORS=(*status.ERRORS,*extras)
    support_path=runtime/"authoring/public_publication_v1/source_support.py"
    support=loaded("legacy_status_owner_source_support",support_path,
        originals["authoring/public_publication_v1/source_support.py"][0])
    for name,module in tuple(sys.modules.items()):
        if name=="hepta" or name.startswith("hepta.") or name=="tools" or name.startswith("tools."):
            filename=getattr(module,"__file__",None)
            assert not filename or Path(filename).resolve().is_relative_to(hepta)
    api=support.tools(hepta)
    primitive=originals["native/extract_body_adapter.hepta"][0]
    composition=json.loads(originals["native/extract_body_adapter_composition.json"][0])
    assert composition["source"]==pin(primitive)
    renamed,changes=support.renamed(api,primitive,{"HEXACA01":"PJLSA001"},"legacy_status_owner_continuation_adapter")
    combined,roots,imports=read.merge_primitives(api,support,renamed,composition,originals)
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FAULT=0xfffffff9,CANCELLED=0xfffffff7,
        FIRST_ERROR=0xffff0000,CALL=0xfffffff0,GROW=0xffffffd0,WAIT=0xffffffdf,DELIVERY=0xffffffcd,
        MAX_U32=(1<<32)-1,MAX_FD=(1<<31)-1,MAXIMUM=(1<<64)-1,ACTION=256)
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJLSQ001","PUBLIC_REQUEST":"PJOOQ001","RESPONSE":"PJOOR001","STATE":"PJLSS001","ACK":"PJLSA001",
        "OP_REQUEST":"PJLSOQ01","PREFLIGHT":"PJOGR001","BINDING":"PJBOR001","PARAMS":"PJOPR001",
        "RECORD":"PJRCR001","PROFILE":"PJBOP001",
        "CAP_REQUEST":"PJLSCQ01","CAP_INFO":"PJLSCR01","CAP_REPLY":"PJSER001",
        "ACQUIRE_REQUEST":"PJLSAQ01","STARTUP_STATE":"HCSRS001",
        "SCHEDULE_REQUEST":"PJSOQ001","SCHEDULE_REPLY":"PJSOR001","POLL_REQUEST":"HIAJPL01","POLL_REPLY":"HIAJPO01",
        "CLOCK_REQUEST":"PJONC001","CLOCK_REPLY":"PJONCT01","TERMINAL_REQUEST":"PJTOQ001","TERMINAL_REPLY":"PJTOR001",
        "LIFECYCLE_REQUEST":"PJLOQ001","LIFECYCLE_REPLY":"PJLOR001","VALUE_REQUEST":"HJSVS002","VALUE_REPLY":"HJSVR002",
        "FILTER_REQUEST":"PJSFFQ01","FILTER_REPLY":"PHPRS001","DIAGNOSTIC_REQUEST":"HSJERQ01","DIAGNOSTIC_REPLY":"HSJERR01",
        "SLEEP_REQUEST":"PJSSLP01","SLEEP_REPLY":"PJSSLR01","ERRNO_REQUEST":"HMDERQ01","ERRNO_REPLY":"HMDERR01"
    }.items()})
    raw,aliases,proof=support.compile_new(api,combined,roots,pseudo[0].decode()+"\n"+status.literals(),
        constants,"runtime_"+PREFIX)
    compiler_sources={}
    for name,module in tuple(sys.modules.items()):
        if name=="hepta" or name.startswith("hepta.") or name=="tools" or name.startswith("tools."):
            filename=getattr(module,"__file__",None)
            if filename:
                path=Path(filename).resolve(strict=True);assert path.is_relative_to(hepta)
                compiler_sources[path]=status.capture(path)
    for n,v in originals.items():assert status.capture(runtime/n)==v
    for n,v in standard.items():assert status.capture(rust_std/n)==v
    for n,v in helpers.items():assert status.capture(helper_source/n)==v
    for module,value in previous.values():assert status.capture(Path(module.__file__))==value
    for path,value in compiler_sources.items():assert status.capture(path)==value
    assert status.capture(status_source/"observation_status_owner.pseudo")==old_owner
    assert status.capture(read_source/"observation_legacy_read_owner.pseudo")==old_transport
    assert status.capture(projection_path)==projection_raw
    assert status.capture(Path(__file__))==author
    assert status.capture(HERE/"observation_legacy_status_owner.pseudo")==pseudo
    proof.update(schema="hepta.runtime.legacy-status-owner-author.v1",aliases=aliases,
        original_status_author=pin(previous["status"][1][0]),original_read_author=pin(previous["read"][1][0]),
        author=pin(author[0]),pseudo=pin(pseudo[0]),projection=pin(projection_raw[0]),whole_owner_inverse=inverse,
        action_magic_changes=changes,additional_inverse_imports=imports,generated_error_literals=pin(status.literals().encode()),
        runtime_references={n:pin(v[0]) for n,v in originals.items()},rust_1_95_sources={n:pin(v[0]) for n,v in standard.items()},
        helper_sources={n:pin(v[0]) for n,v in helpers.items()},
        loaded_compiler_sources={str(p.relative_to(hepta)):pin(v[0]) for p,v in compiler_sources.items()},
        local_children={0:"actual-installed-cell-and-initial-env-selections",1:"original-installed-or-env-helper-acquisition",
            2:"original-observation-schedule",3:"original-monotonic-clock",4:"original-direct-legacy-status-operation",
            5:"original-terminal-projection",6:"original-Value-parser",7:"original-lifecycle-projection",
            8:"original-five-second-helper",9:"original-Value-error",10:"original-one-hundred-millisecond-sleep",
            11:"original-errno-Display"},
        routes=[4,5],public_input="PJOOQ001",public_wait_seconds=0,private_input="PJLSQ001",
        private_key_must_equal_record=True,original_preacquisition_order=["witness","terminal","lifecycle"],
        original_helper_timeout_seconds=5,original_sleep_milliseconds=100,
        public_route_qualified=False,native_executed=False,rust_executed=False)
    return {PREFIX+".hepta":raw,PREFIX+".pseudo":pseudo[0],PREFIX+"_composition.json":support.ENCODE(proof)}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","rust-std","status-source","read-source","helper-source","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args();result=derive(a.runtime,a.hepta,a.rust_std,a.status_source,a.read_source,a.helper_source)
    a.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    for n,raw in result.items():(a.output/n).write_bytes(raw)
    print(json.dumps({n:pin(v) for n,v in result.items()},sort_keys=True),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
