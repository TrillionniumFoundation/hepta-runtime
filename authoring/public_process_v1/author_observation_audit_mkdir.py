#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author full create_dir_all with real shared statx atomic continuations."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
SOURCE="native/shell_capture_mkdir.hepta"
SUPPORT="authoring/public_publication_v1/source_support.py"
REFERENCES={
    SOURCE:"251b0c83afea0a050c2a71644b2c8e3246c6039888366408c3b98beb17ccaff6",
    "native/shell_capture_mkdir_reuse.json":"3b45617c5d6f820b7f2871e7562782443619360654dc9dc5a8674615c72b1a2e",
    SUPPORT:"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "src/mcp/runtime/jobs.rs":"821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
}
def derive(runtime,hepta):
    captured={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in captured.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:
            raise ValueError("Original atomic mkdir authority differs: "+name)
    support=ModuleType("observation_audit_mkdir_support")
    exec(compile(captured[SUPPORT],str(runtime/SUPPORT),"exec"),support.__dict__)
    roots={"parent_prefix":"f3","load":"f17","get":"f18","put":"f19"}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,PENDING=0xfffffffd,MAXIMUM=(1<<64)-1,
        REQUEST=support.WORD("PJAUMQ01"),RESPONSE=support.WORD("PJAUMR01"),
        STATE=support.WORD("PJAUMW01"),EFFECT=support.WORD("PJAUMFX1"))
    pseudo=(HERE/"observation_audit_mkdir.pseudo").read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),captured[SOURCE],roots,
        pseudo.decode(),constants,"runtime_public_process_observation_audit_mkdir_v1")
    support.require(all((runtime/name).read_bytes()==data for name,data in captured.items()),
                    "Original atomic mkdir authority changed during generation")
    proof.update(schema="hepta.runtime.public-process.observation-audit-mkdir-author.v1",
        aliases=aliases,author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo),
        original_references={name:support.identity(data) for name,data in captured.items()},
        rust_authority={"release":"1.95.0","commit":"59807616e1fa2540724bfbac14d7976d7e4a3860",
            "path":"library/std/src/sys/fs/unix.rs",
            "sha256":"77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d",
            "function":"try_statx"},
        atomic_effects={"5":"load same installed AtomicU8 relaxed","6":"store selected 1/2 relaxed"},
        public_cache_parameters=False,serial_cache_qualification_relabelled=False,
        public_route_qualified=False)
    return raw,support.ENCODE(proof)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True)
    prefix=a.output/"public_process_observation_audit_mkdir_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()

