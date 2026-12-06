#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve the complete original Profile and PrivateRoot bodies in one oracle."""
import argparse
import hashlib
from pathlib import Path
import sys
from types import ModuleType

BUILDER='9176b75e472570beb281b11bb072aab37a509274a547480e8eac36ac45ea45d5'
BRIDGE='ff88ab43e485dcf04c794628e291d0c6685d0f5b5bd4b360a4f03704b5afdff0'
POOL='6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a'

def main():
    parser=argparse.ArgumentParser(add_help=False)
    parser.add_argument('--profile-builder',type=Path,required=True)
    parser.add_argument('--profile-bridge',type=Path,required=True)
    args,remaining=parser.parse_known_args()
    builder=args.profile_builder.resolve(strict=True);bridge_path=args.profile_bridge.resolve(strict=True)
    raw=builder.read_bytes();assert hashlib.sha256(raw).hexdigest()==BUILDER
    old=b'a.source/"pool_profile_capability_original_bridge.rs"'
    new=b'a.source/"pool_private_root_original_bridge.rs"'
    assert raw.count(old)==1
    projected=raw.replace(old,new);assert projected.replace(new,old)==raw
    module=ModuleType('complete_profile_private_root_original');module.__file__=str(builder)
    exec(compile(projected,str(builder),'exec',dont_inherit=True),module.__dict__)
    original_derive=module.derive
    def derive(runtime,transport,capture,pin):
        capture(Path(__file__))
        assert capture(builder)==raw
        original_bridge=capture(bridge_path);assert pin(original_bridge)['sha256']==BRIDGE
        pool_path=runtime/'src/mcp/runtime/ssh_observation_pool.rs'
        pool=capture(pool_path);assert pin(pool)['sha256']==POOL
        selections=[]
        def interval(first,last):
            first=first.encode();last=last.encode()
            assert pool.count(first)==1 and pool.count(last)==1
            start=pool.index(first);end=pool.index(last);assert start<end
            text=pool[start:end]
            selections.append(dict(path=str(pool_path),first_byte=start,last_byte=end,identity=pin(text)))
            return text
        lifecycle=interval('struct PrivateRoot {','#[derive(Clone, Debug, PartialEq, Eq)]\nstruct ProcessIdentity')
        control=interval('fn check_control_socket_path(', '// OpenSSH links its listening temporary socket')
        constant=b'const CONTROL_SOCKET_PATH_BYTES: usize = 108 - 17 - 1;'
        assert pool.count(constant)==1
        shutdown=interval('\t\tself.root.verify(&self.profile)?;\n\t\t// Unknown entries are never recursively removed or adopted.', '\n\t\tOk(())\n\t}\n}\n\n#[cfg(test)]')
        changed_shutdown=shutdown.replace(b'self.root',b'root').replace(b'self.profile',b'profile')
        assert changed_shutdown.replace(b'root.verify(&profile)',b'self.root.verify(&self.profile)').replace(b'&root.path',b'&self.root.path')==shutdown
        marker=b'fn reference_view(profile: &Profile) -> serde_json::Value {'
        endmarker=b'\nfn reference_command('
        assert original_bridge.count(marker)==original_bridge.count(endmarker)==1
        view=original_bridge[original_bridge.index(marker):original_bridge.index(endmarker)]
        combined=(b'\nmod private_root_reference {\nuse super::*;\nuse super as profile;\n'
            b'use anyhow::anyhow;\nuse ring::rand::{SecureRandom,SystemRandom};\n'+constant+b'\n'+control+b'\n'+lifecycle+b'\n'+view+
            b'\nfn root_final_remove(root:&PrivateRoot,profile:&Profile)->Result<()> {\n'+changed_shutdown+b'\nOk(())\n}\n'+transport+b'\n}\n'
            b'pub(super) fn profile_reference_main()->Result<()> {private_root_reference::run()}\n')
        files,proof=original_derive(runtime,combined,capture,pin)
        profile=capture(runtime/'src/mcp/runtime/ssh_observation_profile.rs')
        assert files['src/mcp/runtime/profile.rs']==profile+b'\n'+combined
        assert lifecycle in files['src/mcp/runtime/profile.rs']
        proof.update(complete_private_root_original_unchanged=True,complete_control_path_original_unchanged=True,
            complete_private_root_selections=selections,pool_source=pin(pool),original_profile_transport=pin(original_bridge),
            selected_profile_view=pin(view),root_transport=pin(transport),combined_append=pin(combined),
            original_builder=pin(raw),executed_builder=pin(projected),builder_edit=dict(before=old.decode(),after=new.decode()),
            builder_whole_inverse_exact=True,shutdown_original=shutdown.decode(),shutdown_mechanical_reference=changed_shutdown.decode(),
            shutdown_whole_inverse_exact=True,original_ring_secure_random_unchanged=True)
        return files,proof
    module.derive=derive
    sys.argv=[str(Path(__file__)),*remaining]
    module.main()

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
