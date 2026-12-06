#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the complete original process_identity under the fixed Rust toolchain."""
import argparse
import hashlib
from pathlib import Path
import sys
from types import ModuleType

BUILDER='9176b75e472570beb281b11bb072aab37a509274a547480e8eac36ac45ea45d5'
POOL='6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a'

def main():
    p=argparse.ArgumentParser(add_help=False);p.add_argument('--profile-builder',type=Path,required=True)
    a,remaining=p.parse_known_args();builder=a.profile_builder.resolve(strict=True)
    raw=builder.read_bytes();assert hashlib.sha256(raw).hexdigest()==BUILDER
    old=b'a.source/"pool_profile_capability_original_bridge.rs"'
    new=b'a.source/"pool_process_identity_original_driver.rs"'
    assert raw.count(old)==1;projected=raw.replace(old,new);assert projected.replace(new,old)==raw
    module=ModuleType('pool_process_identity_fixed_original');module.__file__=str(builder)
    exec(compile(projected,str(builder),'exec',dont_inherit=True),module.__dict__)
    original_derive=module.derive
    def derive(runtime,driver,capture,pin):
        capture(Path(__file__));assert capture(builder)==raw
        path=runtime/'src/mcp/runtime/ssh_observation_pool.rs';pool=capture(path);assert pin(pool)['sha256']==POOL
        first=b'#[derive(Clone, Debug, PartialEq, Eq)]\nstruct ProcessIdentity {';last=b'\nstruct OwnedChild {'
        assert pool.count(first)==pool.count(last)==1
        start=pool.index(first);end=pool.index(last);assert start<end
        original=pool[start:end]
        fnstart=original.index(b'fn process_identity(');function=original[fnstart:]
        fixture=function.replace(b'fn process_identity(',b'fn process_identity_fixture(').replace(b'"/proc/{pid}"',b'"/tmp/h{pid}"')
        assert fixture.replace(b'fn process_identity_fixture(',b'fn process_identity(').replace(b'"/tmp/h{pid}"',b'"/proc/{pid}"')==function
        assert driver.count(b'ORIGINAL_IDENTITY')==driver.count(b'FIXTURE_IDENTITY')==1
        executed=driver.replace(b'ORIGINAL_IDENTITY',original).replace(b'FIXTURE_IDENTITY',fixture)
        assert executed.replace(fixture,b'FIXTURE_IDENTITY').replace(original,b'ORIGINAL_IDENTITY')==driver
        combined=(b'\nmod process_identity_reference {\nuse anyhow::{Context,Result};\n'
            b'use std::path::PathBuf;\nuse std::os::unix::fs::MetadataExt;\n'+executed+b'\n}\n'
            b'pub(super) fn profile_reference_main()->Result<()> {process_identity_reference::run()}\n')
        files,proof=original_derive(runtime,combined,capture,pin)
        assert files['src/mcp/runtime/profile.rs']==capture(runtime/'src/mcp/runtime/ssh_observation_profile.rs')+b'\n'+combined
        proof.update(complete_original_process_identity_unchanged=True,original_pool=pin(pool),
            complete_identity_and_function=dict(first_byte=start,last_byte=end,identity=pin(original)),
            driver=pin(driver),executed_driver=pin(executed),driver_whole_inverse_exact=True,
            fixture_function=pin(fixture),fixture_only_two_edits=dict(function_name=True,root_literal=True),
            fixture_function_whole_inverse_exact=True,real_proc_original_function_available=True,
            fixture_is_not_physical_proc_identity=True,original_builder=pin(raw),executed_builder=pin(projected),
            builder_whole_inverse_exact=True,package_name_is_original_build_transport_only=True,
            complete_Profile_behavior_qualified=False,owned_child_qualified=False)
        return files,proof
    module.derive=derive;sys.argv=[str(Path(__file__)),*remaining];module.main()

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
