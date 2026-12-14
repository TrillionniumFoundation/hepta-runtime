#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the request-owned original default native direct observation path."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from types import ModuleType
from author_observation_preflight import REFERENCES as BUFFER_REFERENCES

HERE=Path(__file__).resolve().parent
REFERENCES=BUFFER_REFERENCES|{
    "src/mcp/runtime/ssh.rs":"4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063",
    "src/mcp/runtime/jobs.rs":"821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
}

def constants_source(ssh):
    body=ssh.split("pub fn ssh_base(",1)[1].split("\nasync fn read_bounded",1)[0]
    values=["ssh"]+[json.loads('"'+v+'"') for v in re.findall(r'\.arg\("([^"]*)"\)',body)]
    assert values==["ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=8",
                    "-o","StrictHostKeyChecking=yes","-o","ForwardAgent=no"]
    lines=["def argument_size(index:u64) -> u64:"]
    for i,value in enumerate(values):
        lines += [f"    if index=={i}:",f"        return {len(value.encode())}"]
    lines += ["    return 0","","def argument(w:mutbuf,at:u64,index:u64) -> u64:"]
    for i,value in enumerate(values):
        raw=value.encode()
        lines += [f"    if index=={i}:",f"        put(w,at,{len(raw)})"]
        lines += [f"        store(w,at+{8+j},{b})" for j,b in enumerate(raw+b"\0")]
        lines += [f"        return at+{9+len(raw)}"]
    message=b"SSH deadline exceeds the monotonic clock range"
    lines += ["    return at","","def deadline_error(w:mutbuf,at:u64) -> u64:"]
    lines += [f"    store(w,at+{i},{b})" for i,b in enumerate(message)]
    lines += [f"    return {len(message)}"]
    return "\n".join(lines)+"\n",values

def derive(runtime,hepta):
    source={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in source.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:
            raise ValueError("Direct observation reference differs: "+name)
    support_name,buffer_name,composition_name=BUFFER_REFERENCES
    support=ModuleType("direct_observation_support")
    exec(compile(source[support_name],str(runtime/support_name),"exec"),support.__dict__)
    api=support.tools(hepta)
    base=json.loads(source[composition_name])
    assert base["source"]==support.identity(source[buffer_name])
    renamed,magic_changes=support.renamed(api,source[buffer_name],
        {"HEXACA01":"PJDTA001"},"runtime_direct_observation_buffer_import")
    imports={name:base["aliases"][name] for name in
        ("load","get","put","child","region","region_capacity","reserve","request_grow",
         "pending_grow","admit_growth","delivery_again")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,DELIVERY=0xffffffcd,
        FIRST_ERROR=0xffff0000,MAXIMUM=(1<<64)-1,ACTION=256)
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJDTQ001","RESPONSE":"PJDTR001","STATE":"PJDTS001","ACK":"PJDTA001",
        "PREFLIGHT":"PJOGR001","BINDING":"PJBOR001","PROFILE":"PJBOP001",
        "NATIVE_PAYLOAD":"HIAJOBQ1","NATIVE_PROFILE":"PJBNP001",
        "CLOCK_REQUEST":"PJDCK001","CLOCK_RESULT":"PJDCR001",
        "PREPARE_REQUEST":"PJNPQ001","PREPARE_RESULT":"PJNPR001","ENVELOPE":"HIAJEX01",
        "SUBMIT_REQUEST":"PJDSS001","SUBMIT_RESULT":"PJDSR001","COMMAND":"HSDCMD01",
        "CAPTURE_REQUEST":"PJDCP001","CAPTURE":"HRSCAP01",
        "TRANSPORT_REQUEST":"HRTRQ001","TRANSPORT_RESULT":"HRTRR001",
        "VALUE_RESULT":"HJSVR002","DIAGNOSTIC_REQUEST":"HSJERQ01","DIAGNOSTIC_RESULT":"HSJERR01",
    }.items()})
    pseudo_path=HERE/"observation_direct.pseudo";pseudo=pseudo_path.read_bytes()
    literals,args=constants_source(source["src/mcp/runtime/ssh.rs"].decode())
    raw,aliases,proof=support.compile_new(api,renamed,imports,
        pseudo.decode()+"\n"+literals,constants,"runtime_public_process_observation_direct_v1")
    assert pseudo_path.read_bytes()==pseudo
    assert all((runtime/name).read_bytes()==data for name,data in source.items())
    proof.update(schema="hepta.runtime.public-process.observation-direct-author.v1",
        aliases=aliases,references=REFERENCES,action_magic_changes=magic_changes,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),
        fixed_argv=args,deadline_seconds={"read":15,"status_snapshot":10},
        deadline_established="after preflight, before native_jobs::prepare and wire",
        child_ids=["monotonic-clock","installed-native-prepare","original-direct-submit",
                   "original-direct-caller-future","transport-result","json-value","json-diagnostic"],
        consumes_installed_preflight=True,public_route_qualified=False,
        observation_pool_qualified=False)
    return raw,support.ENCODE(proof)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for field in ("runtime","hepta","output"):p.add_argument("--"+field,type=Path,required=True)
    args=p.parse_args();raw,receipt=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True)
    prefix=args.output/"public_process_observation_direct_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(receipt)

if __name__=="__main__":main()
