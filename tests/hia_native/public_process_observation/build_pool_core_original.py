#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original Profile/Root and four Core methods in a retained oracle."""
import argparse
import hashlib
from pathlib import Path
import sys
from types import ModuleType

BUILDER='9176b75e472570beb281b11bb072aab37a509274a547480e8eac36ac45ea45d5'
BRIDGE='ff88ab43e485dcf04c794628e291d0c6685d0f5b5bd4b360a4f03704b5afdff0'
POOL='6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a'
TOKIO='a1f6cb8d20a378653f2dda59d7137567b07896d76051c19e471812aab86e5229'

def main():
    parser=argparse.ArgumentParser(add_help=False)
    parser.add_argument('--profile-builder',type=Path,required=True)
    parser.add_argument('--profile-bridge',type=Path,required=True)
    parser.add_argument('--tokio-select',type=Path,required=True)
    args,remaining=parser.parse_known_args()
    builder=args.profile_builder.resolve(strict=True);bridge_path=args.profile_bridge.resolve(strict=True)
    tokio_path=args.tokio_select.resolve(strict=True)
    raw=builder.read_bytes();assert hashlib.sha256(raw).hexdigest()==BUILDER
    old=b'a.source/"pool_profile_capability_original_bridge.rs"';new=b'a.source/"pool_core_original_bridge.rs"'
    assert raw.count(old)==1
    projected=raw.replace(old,new);assert projected.replace(new,old)==raw
    module=ModuleType('complete_original_pool_core');module.__file__=str(builder)
    exec(compile(projected,str(builder),'exec',dont_inherit=True),module.__dict__)
    original_derive=module.derive
    def derive(runtime,transport,capture,pin):
        capture(Path(__file__));assert capture(builder)==raw
        tokio=capture(tokio_path);assert pin(tokio)['sha256']==TOKIO
        original_bridge=capture(bridge_path);assert pin(original_bridge)['sha256']==BRIDGE
        pool_path=runtime/'src/mcp/runtime/ssh_observation_pool.rs'
        pool=capture(pool_path);assert pin(pool)['sha256']==POOL
        selections=[]
        def interval(first,last):
            first=first.encode();last=last.encode()
            assert pool.count(first)==pool.count(last)==1,(first,last)
            start=pool.index(first);end=pool.index(last);assert start<end
            selected=pool[start:end]
            selections.append(dict(path=str(pool_path),first_byte=start,last_byte=end,identity=pin(selected)))
            return selected
        root=interval('struct PrivateRoot {','#[derive(Clone, Debug, PartialEq, Eq)]\nstruct ProcessIdentity')
        control=interval('fn check_control_socket_path(', '// OpenSSH links its listening temporary socket')
        constant=b'const CONTROL_SOCKET_PATH_BYTES: usize = 108 - 17 - 1;';assert pool.count(constant)==1
        structure=interval('struct Core {','#[derive(Clone, Copy)]\nenum Mode {')
        unrelated=(b'\tchildren: AsyncMutex<BTreeMap<u64, Arc<OwnedChild>>>,\n'
            b'\tmasters: AsyncMutex<BTreeMap<String, Entry>>,\n'
            b'\tbackground: Mutex<JoinSet<Result<()>>>,\n'
            b'\tmaintenance_changed: Notify,\n\tsequence: AtomicU64,\n')
        assert structure.count(unrelated)==1
        reduced=structure.replace(unrelated,b'')
        assert reduced.replace(b'\towner_tid:',unrelated+b'\towner_tid:')==structure
        scope=interval('enum ProfileCheckScope {','impl Core {')
        methods=interval('\tasync fn verify_profile(&self, deadline: Instant)', '\tfn arguments(')
        prefix=interval('\t\tself.profile.verify_files()?;\n\t\tself.root.verify(&self.profile)?;',
            '\t\tlet deadline = Instant::now() + Duration::from_secs(30);')
        first=b'fn reference_view(profile: &Profile) -> serde_json::Value {';last=b'\nfn reference_command('
        assert original_bridge.count(first)==original_bridge.count(last)==1
        view=original_bridge[original_bridge.index(first):original_bridge.index(last)]
        combined=(b'\nmod core_reference {\nuse super::*;\nuse super as profile;\n'
            b'use super::super::validation;\nuse std::sync::{Arc,OnceLock};\nuse std::time::Duration;\nuse anyhow::anyhow;\n'
            b'use tokio_util::sync::CancellationToken;\nuse ring::rand::{SecureRandom,SystemRandom};\n'
            +constant+b'\n'+control+b'\n'+root+b'\n'+reduced+b'\n'+scope+b'\nimpl Core {\n'
            +methods+b'\nasync fn initialize_identity_prefix(self: &Arc<Self>) -> Result<()> {\n'
            +prefix+b'\nOk(())\n}\n}\n'+view+b'\n'+transport+b'\n}\n'
            b'pub(super) fn profile_reference_main()->Result<()> {core_reference::run()}\n')
        files,proof=original_derive(runtime,combined,capture,pin)
        before=files['src/mcp/runtime/validation.rs']
        getter=b'\nimpl Workers { pub(super) fn core_reference_active(&self)->usize {self.activity.active()} }\n'
        files['src/mcp/runtime/validation.rs']=before+getter
        assert files['src/mcp/runtime/validation.rs'][:-len(getter)]==before
        proof.update(complete_private_root_original_unchanged=True,complete_core_verification_methods_unchanged=True,
            complete_original_selections=selections,pool_source=pin(pool),tokio_select=pin(tokio),
            core_struct_original=structure.decode(),core_struct_projection=reduced.decode(),
            omitted_unreferenced_outer_owner_fields=unrelated.decode(),core_struct_inverse_exact=True,
            initialization_identity_prefix_only=True,full_initialize_effective_and_master_qualified=False,
            appended_active_getter=pin(getter),original_profile_transport=pin(original_bridge),
            selected_profile_view=pin(view),core_transport=pin(transport),combined_append=pin(combined),
            original_builder=pin(raw),executed_builder=pin(projected),builder_edit=dict(before=old.decode(),after=new.decode()),
            builder_whole_inverse_exact=True,original_tokio_select_and_completion_unchanged=True)
        return files,proof
    module.derive=derive
    sys.argv=[str(Path(__file__)),*remaining];module.main()

if __name__=='__main__':
    sys.dont_write_bytecode=True;main()
