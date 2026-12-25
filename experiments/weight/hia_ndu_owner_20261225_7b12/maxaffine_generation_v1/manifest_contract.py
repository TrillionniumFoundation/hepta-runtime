# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete typed manifests and exact endpoint edit relations."""
from copy import deepcopy
import json
from pathlib import Path
import re
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"maxaffine_native_v1"))
from dot_contract import canonical,sha,PROFILE_SHA,VECTOR_BYTES
from endpoint_codec import checked_pair

MAX_CHUNKS=64
MAX_PAIRS=512
MAX_MANIFEST_BYTES=262144
HASH=re.compile(r"[0-9a-f]{64}\Z")
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}\Z")


class Rejected(Exception):
    def __init__(self,code,message):
        self.code=code
        super().__init__(message)


def require(condition,code,message):
    if not condition:raise Rejected(code,message)


def digest(value):
    return type(value) is str and HASH.fullmatch(value) is not None and value!="0"*64


def named(value):
    return type(value) is str and NAME.fullmatch(value) is not None


def typed_integer(value,lower,upper):
    return type(value) is int and lower<=value<=upper


def parse(raw,limit=MAX_MANIFEST_BYTES):
    require(type(raw) is bytes and len(raw)<=limit,"E_GEN_WIRE","bounded canonical bytes required")
    def object_pairs(pairs):
        result={}
        for name,value in pairs:
            if name in result:raise ValueError("duplicate object key")
            result[name]=value
        return result
    try:
        result=json.loads(raw,object_pairs_hook=object_pairs)
        valid=canonical(result)==raw
    except (ValueError,TypeError,OverflowError):valid=False
    require(valid,"E_GEN_WIRE","canonical typed JSON required")
    return result


def validate_contract(contract):
    fields={"schema","namespace","native_profile_sha256","native_artifact_sha256",
        "lineage_source_binding_sha256","lineage_source_owners_sha256","control_sha256",
        "model_sha256","dataset_sha256","scientific_protocol_sha256","quality_contract_sha256",
        "validator_sha256","layout","layout_sha256","scope"}
    require(type(contract) is dict and set(contract)==fields,"E_GEN_CONTRACT","complete generation contract required")
    require(contract["schema"]=="hepta.wsp.alpha48-generation-contract.v1"
        and named(contract["namespace"]) and contract["native_profile_sha256"]==PROFILE_SHA,
        "E_GEN_CONTRACT","generation namespace or native profile differs")
    require(contract["scope"] in ("isolated-actual-transaction-probe","isolated-synthetic-qualification"),
        "E_GEN_SCOPE","this implementation has no production publication authority")
    for key in fields:
        if key.endswith("_sha256"):require(digest(contract[key]),"E_GEN_CONTRACT","canonical identity required")
    layout=contract["layout"]
    require(type(layout) is list and 1<=len(layout)<=MAX_CHUNKS,"E_GEN_LAYOUT","complete bounded chunk layout required")
    require(sha(canonical(layout))==contract["layout_sha256"],"E_GEN_LAYOUT","layout digest differs")
    ids=set();previous=None
    for row in layout:
        require(type(row) is dict and set(row)=={"id","root","node","action","first_vector","vectors"},
            "E_GEN_LAYOUT","exact coordinate fields required")
        require(named(row["id"]) and row["id"] not in ids,"E_GEN_LAYOUT","duplicate or invalid chunk identity")
        ids.add(row["id"])
        require(typed_integer(row["root"],0,2) and typed_integer(row["node"],0,4095)
            and typed_integer(row["action"],0,5) and typed_integer(row["vectors"],1,64)
            and typed_integer(row["first_vector"],0,16384-row["vectors"]),
            "E_GEN_LAYOUT","typed bounded chunk coordinates required")
        token=(row["root"],row["action"],row["first_vector"])
        require(previous is None or previous[0]<token,"E_GEN_LAYOUT","ordered unique coordinate ranges required")
        if previous is not None and previous[1]["root"]==row["root"]:
            require(previous[1]["node"]==row["node"] and
                previous[1]["first_vector"]+previous[1]["vectors"]==row["first_vector"],
                "E_GEN_LAYOUT","root chunk range is incomplete or overlapping")
        previous=(token,row)
    require(len(canonical(contract))<=MAX_MANIFEST_BYTES,"E_GEN_CONTRACT","contract exceeds bound")
    return deepcopy(contract)


def validate_artifact(reference):
    require(type(reference) is dict and set(reference)=={"id","uri","sha256"},
        "E_GEN_ARTIFACT","complete artifact identity required")
    require(type(reference["id"]) is str and 1<=len(reference["id"])<=512
        and type(reference["uri"]) is str and 1<=len(reference["uri"])<=2048
        and digest(reference["sha256"]),"E_GEN_ARTIFACT","bounded artifact identity required")


def validate_manifest(manifest,contract,contract_sha256,*,initial=None):
    require(type(manifest) is dict and set(manifest)=={"schema","contract_sha256","parent_manifest_sha256",
        "edit_plan_sha256","derivation","chunks"},"E_GEN_MANIFEST","complete manifest required")
    require(manifest["schema"]=="hepta.wsp.alpha48-generation-manifest.v1"
        and manifest["contract_sha256"]==contract_sha256,"E_GEN_MANIFEST","manifest contract differs")
    first=manifest["derivation"]=="qualified-source"
    require(first or manifest["derivation"]=="endpoint-edit","E_GEN_MANIFEST","explicit source or edited provenance required")
    require(initial is None or first is initial,"E_GEN_MANIFEST","manifest provenance differs from operation")
    if first:
        require(manifest["parent_manifest_sha256"] is None and manifest["edit_plan_sha256"] is None,
            "E_GEN_MANIFEST","initial source cannot contain an edit lineage")
    else:
        require(digest(manifest["parent_manifest_sha256"]) and digest(manifest["edit_plan_sha256"]),
            "E_GEN_MANIFEST","edited manifest requires exact parent and plan identities")
    chunks=manifest["chunks"]
    require(type(chunks) is list and len(chunks)==len(contract["layout"]),"E_GEN_COVERAGE","complete chunk sequence required")
    for chunk,layout in zip(chunks,contract["layout"]):
        require(type(chunk) is dict and set(chunk)=={"id","bytes","artifact"}
            and chunk["id"]==layout["id"] and type(chunk["bytes"]) is int
            and chunk["bytes"]==layout["vectors"]*VECTOR_BYTES,
            "E_GEN_COVERAGE","missing, duplicate, reordered or resized chunk")
        validate_artifact(chunk["artifact"])
    require(len(canonical(manifest))<=MAX_MANIFEST_BYTES,"E_GEN_MANIFEST","manifest exceeds bound")


def read_complete(manifest,contract,contract_sha256,backend):
    validate_manifest(manifest,contract,contract_sha256)
    bodies=[]
    for chunk in manifest["chunks"]:
        raw=backend.read(deepcopy(chunk["artifact"]))
        require(type(raw) is bytes and len(raw)==chunk["bytes"] and sha(raw)==chunk["artifact"]["sha256"],
            "E_GEN_CONTENT","retained coefficient bytes differ")
        words=struct.unpack("<%dQ"%(len(raw)//8),raw)
        try:
            for index in range(0,len(words),2):checked_pair(words[index],words[index+1])
        except ValueError as error:
            raise Rejected("E_GEN_ENDPOINT","invalid endpoint words in a complete generation") from error
        bodies.append(raw)
    return tuple(bodies)


def validate_plan(plan,contract):
    require(type(plan) is list and 1<=len(plan)<=MAX_PAIRS,"E_GEN_EDIT","one to 512 endpoint-pair edits required")
    positions={row["id"]:(index,row["vectors"]*33) for index,row in enumerate(contract["layout"])}
    previous=None
    for edit in plan:
        require(type(edit) is dict and set(edit)=={"chunk","pair","before","after"}
            and type(edit["chunk"]) is str and edit["chunk"] in positions,"E_GEN_EDIT","known exact edit coordinate required")
        chunk_index,count=positions[edit["chunk"]]
        require(typed_integer(edit["pair"],0,count-1),"E_GEN_EDIT","typed endpoint-pair coordinate required")
        token=(chunk_index,edit["pair"])
        require(previous is None or previous<token,"E_GEN_EDIT","ordered unique edits required")
        previous=token
        for name in ("before","after"):
            words=edit[name]
            require(type(words) is list and len(words)==2 and all(typed_integer(word,0,(1<<64)-1) for word in words),
                "E_GEN_EDIT","two exact binary64 words required")
            try:checked_pair(*words)
            except ValueError as error:raise Rejected("E_GEN_EDIT","edited pair is outside the native profile") from error
        require(edit["before"]!=edit["after"],"E_GEN_EDIT","declared edit must change actual words")


def check_relation(parent,candidate,plan,contract,contract_sha256,parent_bodies,candidate_bodies):
    validate_manifest(candidate,contract,contract_sha256,initial=False)
    validate_plan(plan,contract)
    require(candidate["parent_manifest_sha256"]==sha(canonical(parent)) and
        candidate["edit_plan_sha256"]==sha(canonical(plan)),"E_GEN_LINEAGE","candidate parent or edit plan differs")
    positions={row["id"]:index for index,row in enumerate(contract["layout"])}
    expected=[bytearray(raw) for raw in parent_bodies];changed=set()
    for edit in plan:
        index=positions[edit["chunk"]];offset=16*edit["pair"]
        require(list(struct.unpack_from("<QQ",expected[index],offset))==edit["before"],
            "E_GEN_BEFORE","edit before words differ from the parent")
        struct.pack_into("<QQ",expected[index],offset,*edit["after"]);changed.add(index)
    require(tuple(bytes(raw) for raw in expected)==tuple(candidate_bodies),
        "E_GEN_UNDECLARED","candidate has an omitted, false or additional parameter change")
    for index,(old,new) in enumerate(zip(parent["chunks"],candidate["chunks"])):
        if index not in changed:
            require(canonical(old)==canonical(new),"E_GEN_UNDECLARED","unchanged chunk identity was substituted")
    return dict(changed_chunks=len(changed),changed_endpoint_pairs=len(plan),
        changed_words=sum(a!=b for row in plan for a,b in zip(row["before"],row["after"])))
