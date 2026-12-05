#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author same-child PATH/exec decisions for the fixed direct SSH command."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType
from author_observation_preflight import REFERENCES as BUFFER_REFERENCES
HERE=Path(__file__).resolve().parent
REFERENCES=BUFFER_REFERENCES|{
    "src/mcp/runtime/ssh.rs":"4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063",
    "src/mcp/runtime/ssh_direct.rs":"3f37ddf55a1b0d643639b630817c1fdba16d1c68dc65d2822a77f09ab1ab93f3",
}
AUTHORITIES={"rust_commit":"59807616e1fa2540724bfbac14d7976d7e4a3860","rust_release":"1.95.0","rust_std":[{"name":"std/src/sys/process/unix/unix.rs","bytes":50224,"sha256":"cabba94153bcdae7674f5743886d518db848710aee0ee20abfecf8bb159d3c4b"},{"name":"std/src/sys/process/unix/common.rs","bytes":20660,"sha256":"526cff19f04feca084bbda4f351253579e080f46574087ecf966b55edbb00645"}],"glibc":{"release":"2.43","path":"posix/execvpe.c","sha256":"a9e9e88bd111b869501cfc1d2729a37c8b649648009d80543bbaaaaf3d06acab","bytes":6165,"url":"https://sourceware.org/git/?p=glibc.git;a=blob_plain;f=posix/execvpe.c;hb=glibc-2.43"},"default_path":"/bin:/usr/bin","shell":"/bin/sh"}
def derive(runtime,hepta):
    sources={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in sources.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:
            raise ValueError("Exec search reference changed: "+name)
    support_name,buffer_name,composition_name=BUFFER_REFERENCES
    support=ModuleType("exec_search_support")
    exec(compile(sources[support_name],str(runtime/support_name),"exec"),support.__dict__)
    api=support.tools(hepta);base=json.loads(sources[composition_name])
    assert base["source"]==support.identity(sources[buffer_name])
    renamed,_=support.renamed(api,sources[buffer_name],{},"runtime_exec_path_buffer_import")
    imports={name:base["aliases"][name] for name in ("load","get","put")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,
        COMMAND=support.WORD("HSDCMD01"),STATE=support.WORD("HSEXS001"),RESPONSE=support.WORD("HSEXR001"))
    pseudo=(HERE/"exec_path.pseudo").read_bytes()
    lines=["def default_path_byte(index:u64) -> u64:"]
    for i,c in enumerate(b"/bin:/usr/bin"):
        lines += [f"    if index=={i}:",f"        return {c}"]
    lines += ["    return 0"]
    raw,aliases,proof=support.compile_new(api,renamed,imports,
        pseudo.decode()+"\n"+"\n".join(lines)+"\n",constants,"runtime_public_process_exec_path_v1")
    proof.update(schema="hepta.runtime.public-process.exec-path-author.v1",
        aliases=aliases,references=REFERENCES,authorities=AUTHORITIES,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),
        input_magic="HSDCMD01",output_magic="HSEXR001",workspace_bytes=8192,output_bytes=64,
        parent_prefilter=False,access_precheck=False,replacement_fork=False,
        native_exec_acknowledgement={"sequence":128,"errno":136,"reserved":144},
        exact_original_actor_qualification=False,public_route_qualified=False)
    assert all((runtime/name).read_bytes()==data for name,data in sources.items())
    return raw,support.ENCODE(proof)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,receipt=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True)
    prefix=a.output/"public_process_exec_path_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(receipt)
if __name__=="__main__":main()
