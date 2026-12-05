#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the fixed Rust Linux GNU metadata owner and shared atomic decisions."""
import argparse
import hashlib
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
SOURCE="native/shell_capture_mkdir.hepta"
SUPPORT="authoring/public_publication_v1/source_support.py"
PINS={SOURCE:"251b0c83afea0a050c2a71644b2c8e3246c6039888366408c3b98beb17ccaff6",
      SUPPORT:"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"}
def derive(runtime,hepta):
    inputs={name:(runtime/name).read_bytes() for name in PINS}
    for name,raw in inputs.items():
        if hashlib.sha256(raw).hexdigest()!=PINS[name]:raise ValueError("Metadata source differs: "+name)
    support=ModuleType("runtime_statx_metadata_support")
    exec(compile(inputs[SUPPORT],str(runtime/SUPPORT),"exec"),support.__dict__)
    pseudo=(HERE/"statx_metadata.pseudo").read_bytes()
    constants=dict(REQUEST=support.WORD("PJRSMQ01"),RESPONSE=support.WORD("PJRSMR01"),
        STATE=support.WORD("PJRSMW01"),EFFECT=support.WORD("PJRSMFX1"),
        INVALID=0xffffffff,SHORT=0xfffffffe,PENDING=0xfffffffd,MAXIMUM=(1<<64)-1)
    raw,aliases,proof=support.compile_new(support.tools(hepta),inputs[SOURCE],
        {"load":"f17","get":"f18","put":"f19"},pseudo.decode(),constants,
        "runtime_public_process_statx_metadata_v1")
    if any((runtime/name).read_bytes()!=data for name,data in inputs.items()):
        raise ValueError("Metadata source changed during authoring")
    proof.update(schema="hepta.runtime.public-process.statx-metadata-author.v1",
        aliases=aliases,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),
        original_references={name:support.identity(data) for name,data in inputs.items()},
        rust_authority={"release":"1.95.0","commit":"59807616e1fa2540724bfbac14d7976d7e4a3860",
            "path":"library/std/src/sys/fs/unix.rs",
            "sha256":"77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d",
            "functions":["try_statx","File::file_attr","stat","lstat"]},
        platform="x86_64-unknown-linux-gnu",output_stat64_bytes=144,output_bytes=224,
        shared_atomic_cell_required=True,public_cache_parameters=False,
        original_second_relaxed_load=True,original_conditional_success_store=True,
        public_route_qualified=False)
    return raw,support.ENCODE(proof)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True)
    prefix=a.output/"public_process_statx_metadata_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()
