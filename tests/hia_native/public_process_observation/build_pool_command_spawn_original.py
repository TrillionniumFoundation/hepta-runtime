#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Full original Core::command plus the fixed std fork/exec implementation."""
import argparse,hashlib,json,sys
from pathlib import Path
from types import ModuleType
BUILDER='9176b75e472570beb281b11bb072aab37a509274a547480e8eac36ac45ea45d5'
POOL='6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a'
def main():
    p=argparse.ArgumentParser(add_help=False)
    p.add_argument('--profile-builder',type=Path,required=True)
    a,remaining=p.parse_known_args()
    path=a.profile_builder.resolve(strict=True);raw=path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==BUILDER
    old='a.source/"pool_profile_capability_original_bridge.rs"'
    new='a.source/"pool_command_spawn_original_driver.rs"'
    text=raw.decode();assert text.count(old)==1;text=text.replace(old,new)
    assert text.replace(new,old).encode()==raw
    m=ModuleType('spawn_original_complete');m.__file__=str(Path(__file__))
    exec(compile(text,str(path),'exec',dont_inherit=True),m.__dict__)
    base=m.derive
    def derive(runtime,driver,capture,pin):
        capture(Path(__file__));assert capture(path)==raw
        pool=capture(runtime/'src/mcp/runtime/ssh_observation_pool.rs')
        assert pin(pool)['sha256']==POOL
        first=b'\tfn command(&self, args: &[String]) -> Command {'
        assert pool.count(first)==1
        start=pool.index(first);end=pool.index(b'\n\tasync fn ',start)
        complete=pool[start:end]
        assert len(complete)==804
        key=b'ORIGINAL_COMPLETE_COMMAND';assert driver.count(key)==1
        executed=driver.replace(key,complete)
        assert executed.count(complete)==1 and executed.replace(complete,key)==driver
        combined=b'\nmod command_spawn_reference {\n'+executed+b'\n}\npub(super) fn profile_reference_main()->anyhow::Result<()> {command_spawn_reference::run()}\n'
        files,proof=base(runtime,combined,capture,pin)
        proof.update(schema='hia.pool-command-spawn.original-projection.v1',
            full_pool=pin(pool),complete_command=pin(complete),command_byte_range=[start,end],
            original_builder=pin(raw),executed_builder=pin(text.encode()),whole_builder_inverse_exact=True,
            builder_edits=[dict(old=old,new=new)],driver=pin(driver),executed_driver=pin(executed),
            complete_command_inverse_exact=True,original_command_body_unchanged=True,
            original_std_spawn_invoked_through_as_std_mut=True,
            private_profile_agent_fixture=True,std_child_handoff_boundary=True,
            Tokio_build_child_executed=False,Core_spawn_executed=False,
            public_pool_qualified=False,whole_runtime_qualified=False)
        return files,proof
    m.derive=derive;sys.argv=[str(Path(__file__)),*remaining];m.main()
if __name__=='__main__':sys.dont_write_bytecode=True;main()
