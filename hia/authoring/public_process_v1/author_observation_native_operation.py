#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose one direct native observation with its unchanged absolute deadline."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
REFERENCES={
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/ssh.rs":"4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063",
    "src/mcp/runtime/native_jobs.rs":"7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56",
    "authoring/public_process_v1/observation_prepare.pseudo":"81cd5c37f6a2e1b481f77c6c4cd80134b952205b75fb446dd1bfef3b4edf678a",
    "native/public_read_transport_result.hepta":"32f122de6260800de48710d3e25951ce5f92a6b868a5e2723b6d89614ba9f69f",
    "native/serde_json_span.hepta":"eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d",
    "native/serde_error.hepta":"14eea1ebc4bd12cb10e961d61bea58dded9befb15a3c67191fe6301577bc00e9",
}
RUST_TIME_AUTHORITY={"commit":"59807616e1fa2540724bfbac14d7976d7e4a3860","release":"1.95.0",
    "sources":{
        "std/src/sys/time/unix.rs":{"bytes":4999,"sha256":"2250ca181d117737d32734c50156a7a9e74852251a17bf70b2a002b8d6fbac43"},
        "std/src/sys/pal/unix/time.rs":{"bytes":8107,"sha256":"4f48c25a49fedfba0ac1c33bbe10374c7e31ea0282cb98ef1cc2b9ae52cc345d"}}}
CHILDREN=("original-monotonic-clock","installed-native-preparation","borrowed-image-materialization",
          "original-fixed-ssh-command","original-direct-capture","original-transport-result",
          "original-value-parser","original-json-diagnostic")

def derive(runtime,hepta):
    originals={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in originals.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:raise ValueError("Original native operation source differs: "+name)
    support_path=runtime/"authoring/public_publication_v1/source_support.py"
    support=ModuleType("observation_native_operation_author_support")
    exec(compile(originals[str(support_path.relative_to(runtime))],str(support_path),"exec"),support.__dict__)
    api=support.tools(hepta);original=originals["native/extract_body_adapter.hepta"]
    composition=json.loads(originals["native/extract_body_adapter_composition.json"])
    support.require(support.identity(original)==composition["source"],"Original continuation identity differs")
    renamed,magic_changes=support.renamed(api,original,{"HEXACA01":"PJONOA01"},"observation_native_operation_adapter")
    roots={name:composition["aliases"][name] for name in (
        "load","get","put","child","region","region_capacity","reserve","request_grow",
        "pending_grow","admit_growth","delivery_again")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FAULT=0xfffffff9,CANCELLED=0xfffffff7,
        FIRST_ERROR=0xffff0000,CALL=0xfffffff0,GROW=0xffffffd0,WAIT=0xffffffdf,DELIVERY=0xffffffcd,
        MAX_U32=(1<<32)-1,MAXIMUM=(1<<64)-1,ACTION=256)
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJONOQ01","RESPONSE":"PJOOR001","STATE":"PJONOS01","ACK":"PJONOA01",
        "PROFILE":"PJBNP001","PAYLOAD":"HIAJOBQ1","CLOCK_REQUEST":"PJONC001","CLOCK_RESULT":"PJONCT01",
        "PREPARE_REQUEST":"PJNPQ001","PREPARED":"PJNPR001","MATERIALIZE_REQUEST":"PJONMQ01",
        "COMMAND_REQUEST":"PJODCQ01","COMMAND_RESULT":"PJODCR01","CAPTURE_REQUEST":"PJODSQ01",
        "CAPTURE":"HRSCAP01","TRANSPORT_REQUEST":"HRTRQ001","TRANSPORT_RESULT":"HRTRR001",
        "VALUE_REQUEST":"HJSVS002","VALUE_RESULT":"HJSVR002",
        "DIAGNOSTIC_REQUEST":"HSJERQ01","DIAGNOSTIC_RESULT":"HSJERR01"}.items()})
    path=HERE/"observation_native_operation.pseudo";pseudo=path.read_bytes()
    raw,aliases,proof=support.compile_new(api,renamed,roots,pseudo.decode(),constants,
        "runtime_public_process_observation_native_operation_v1")
    support.require(all((runtime/name).read_bytes()==value for name,value in originals.items()),"Original native operation source changed")
    support.require(path.read_bytes()==pseudo,"Native operation changed during generation")
    proof.update(schema="hepta.runtime.public-process.observation-native-operation-author.v1",aliases=aliases,
        references=REFERENCES,rust_time_authority=RUST_TIME_AUTHORITY,action_magic_changes=magic_changes,
        pseudo=support.identity(pseudo),author=support.identity(Path(__file__).read_bytes()),
        local_children=dict(enumerate(CHILDREN)),deadline_seconds={"read":15,"status_snapshot":10},
        absolute_deadline_u128_low_high=True,clock_read_exactly_once_before_prepare=True,
        completed_children_retained_for_delivery=True,original_json_parser_and_diagnostic_required=True,
        accepts_requested_pool_or_performs_fallback=False,public_route_qualified=False)
    return raw,support.ENCODE(proof)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();raw,proof=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True,exist_ok=False);stem=args.output/"public_process_observation_native_operation_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()
