#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build complete fixed OwnedChild methods in the original Rust dependency graph."""
import argparse,hashlib,sys
from pathlib import Path
from types import ModuleType
BUILDER='9176b75e472570beb281b11bb072aab37a509274a547480e8eac36ac45ea45d5'
POOL='6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a'
POSTSPAWN='242fb404e67759ebc8287dcc0f0dd2017a5066d408a6219e345ba4448567dfa5'
PIDFD_BLOCK=b'\t\tlet pid = child.id().unwrap_or(0);\n\t\tlet fd = if pid == 0 {\n\t\t\t-1\n\t\t} else {\n\t\t\tunsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) }\n\t\t};\n\t\tlet pidfd = if fd < 0 {\n\t\t\tNone\n\t\t} else {\n\t\t\tSome(unsafe { OwnedFd::from_raw_fd(fd as i32) })\n\t\t};\n'
def main():
 p=argparse.ArgumentParser(add_help=False);p.add_argument('--profile-builder',type=Path,required=True);a,remaining=p.parse_known_args()
 path=a.profile_builder.resolve(strict=True);raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==BUILDER
 old=b'a.source/"pool_profile_capability_original_bridge.rs"';new=b'a.source/"pool_owned_child_original_driver.rs"'
 assert raw.count(old)==1;projected=raw.replace(old,new);assert projected.replace(new,old)==raw
 m=ModuleType('pool_owned_child_complete_original');m.__file__=str(path);exec(compile(projected,str(path),'exec',dont_inherit=True),m.__dict__);base=m.derive
 def derive(runtime,driver,capture,pin):
  capture(Path(__file__));assert capture(path)==raw
  import json
  projection=json.loads(capture(Path(__file__).parent/'pool_owned_child_driver_projection.json'))
  assert pin(driver)==projection['new']
  restored=driver
  for item in reversed(projection['edits']):
   before=item['old'].encode();after=item['new'].encode();assert restored.count(after)==1;restored=restored.replace(after,before)
  assert pin(restored)==projection['old']=={'bytes':4903,'sha256':'8261f698127fd19dd2506f66163cf1eb716780ab8ca83cc25e7e344e99e6531d'}
  source=capture(runtime/'src/mcp/runtime/ssh_observation_pool.rs');assert pin(source)['sha256']==POOL
  first=b'#[derive(Clone, Debug, PartialEq, Eq)]\nstruct ProcessIdentity {';last=b'\ntype Ready ='
  assert source.count(first)==source.count(last)==1;start=source.index(first);end=source.index(last);assert start<end;complete=source[start:end]
  reap=b'const REAP: Duration = Duration::from_secs(3);';assert source.count(reap)==1
  assert source.count(PIDFD_BLOCK)==1
  ctor=source[source.index(PIDFD_BLOCK):source.index(PIDFD_BLOCK)+len(PIDFD_BLOCK)]
  assert driver.count(b'ORIGINAL_PIDFD_BLOCK')==driver.count(b'ORIGINAL_IDENTITY_AND_OWNED_CHILD')==driver.count(b'ORIGINAL_REAP_CONSTANT')==1
  executed=driver.replace(b'ORIGINAL_IDENTITY_AND_OWNED_CHILD',complete).replace(b'ORIGINAL_REAP_CONSTANT',reap).replace(b'ORIGINAL_PIDFD_BLOCK',ctor)
  assert executed.replace(complete,b'ORIGINAL_IDENTITY_AND_OWNED_CHILD').replace(reap,b'ORIGINAL_REAP_CONSTANT').replace(ctor,b'ORIGINAL_PIDFD_BLOCK')==driver
  post=capture(runtime/'src/mcp/runtime/ssh_observation_postspawn.rs');assert pin(post)['sha256']==POSTSPAWN
  combined=b'\nmod owned_child_reference {\n'+executed+b'\nmod postspawn {\n'+post+b'\n}\n}\npub(super) fn profile_reference_main()->anyhow::Result<()> {owned_child_reference::run()}\n'
  files,proof=base(runtime,combined,capture,pin)
  assert files['src/mcp/runtime/profile.rs']==capture(runtime/'src/mcp/runtime/ssh_observation_profile.rs')+b'\n'+combined
  proof.update(original_pool=pin(source),complete_identity_and_owned_child=dict(first_byte=start,last_byte=end,identity=pin(complete)),original_postspawn=pin(post),original_reap_constant=pin(reap),original_complete_pidfd_constructor=pin(ctor),unavailable_id_case_uses_actual_reaped_Child=True,driver=pin(driver),executed_driver=pin(executed),whole_driver_inverse_exact=True,original_builder=pin(raw),executed_builder=pin(projected),whole_builder_inverse_exact=True,complete_signal_wait_terminal_verify_live_stop_unchanged=True,complete_postspawn_module_unchanged=True,real_Tokio_Child_and_AsyncMutex=True,fixture_creation_is_not_Core_spawn=True,source_only_build=True,owned_child_behavior_qualified=False,public_pool_qualified=False)
  return files,proof
 m.derive=derive;sys.argv=[str(Path(__file__)),*remaining];m.main()
if __name__=='__main__':sys.dont_write_bytecode=True;main()
