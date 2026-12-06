#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain full original Child methods, Waiting and original dependency closure."""
import argparse,hashlib,json,sys
from pathlib import Path
from types import ModuleType
BUILDER='9176b75e472570beb281b11bb072aab37a509274a547480e8eac36ac45ea45d5'
POOL='6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a'
POST='242fb404e67759ebc8287dcc0f0dd2017a5066d408a6219e345ba4448567dfa5'
PIDFD=b'\t\tlet pid = child.id().unwrap_or(0);\n\t\tlet fd = if pid == 0 {\n\t\t\t-1\n\t\t} else {\n\t\t\tunsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) }\n\t\t};\n\t\tlet pidfd = if fd < 0 {\n\t\t\tNone\n\t\t} else {\n\t\t\tSome(unsafe { OwnedFd::from_raw_fd(fd as i32) })\n\t\t};\n'
def main():
 p=argparse.ArgumentParser(add_help=False);p.add_argument('--profile-builder',type=Path,required=True);a,remaining=p.parse_known_args()
 path=a.profile_builder.resolve(strict=True);raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==BUILDER
 source=Path(__file__).parent
 edits=[('"tokio-util","schemars")','"tokio-util","schemars","sha2","tempfile")'),('a.source/"pool_profile_capability_original_bridge.rs"','a.source/"pool_postspawn_original_driver.rs"'),
  ('tmp=a.output/"tmp"','tmp=a.output.parent.parent/"psq-2c241863-v3"'),
  ('        guard.tree(crate/"target")','''        test_build=commands.run("cargo-original-tests-build",[cargo,"test","--locked","--offline","--no-run","--message-format=json"],cwd=crate,env=env,timeout=300)
        tests=[json.loads(line) for line in test_build.splitlines() if line.startswith(b"{")]
        binaries_test=[row for row in tests if row.get("reason")=="compiler-artifact" and row.get("executable") and row.get("profile",{}).get("test")]
        assert len(binaries_test)==1
        test_binary=Path(binaries_test[0]["executable"]).resolve(strict=True);guard.capture(test_binary)
        original_tests=commands.run("original-postspawn-nine-tests",[test_binary,"postspawn::tests::","--test-threads=1"],cwd=crate,env=env,timeout=30)
        assert b"9 passed; 0 failed" in original_tests
        guard.tree(crate/"target")''')]
 text=raw.decode()
 for old,new in edits:assert text.count(old)==1;text=text.replace(old,new)
 restored=text
 for old,new in reversed(edits):assert restored.count(new)==1;restored=restored.replace(new,old)
 assert restored.encode()==raw
 m=ModuleType('postspawn_original_complete');m.__file__=str(Path(__file__))
 exec(compile(text,str(path),'exec',dont_inherit=True),m.__dict__);base=m.derive
 def derive(runtime,driver,capture,pin):
  capture(Path(__file__));assert capture(path)==raw
  projection=json.loads(capture(source/'pool_postspawn_original_driver_projection.json'))
  assert pin(driver)==projection['new'];inverse=driver
  for e in reversed(projection['edits']):
   old,new=e['old'].encode(),e['new'].encode();assert inverse.count(new)==1;inverse=inverse.replace(new,old)
  retained=capture(source/'retained_pool_owned_child_original_driver.rs')
  assert inverse==retained and pin(inverse)==projection['old']
  pool=capture(runtime/'src/mcp/runtime/ssh_observation_pool.rs');assert pin(pool)['sha256']==POOL
  first=b'#[derive(Clone, Debug, PartialEq, Eq)]\nstruct ProcessIdentity {';last=b'\ntype Ready ='
  assert pool.count(first)==pool.count(last)==1;start=pool.index(first);end=pool.index(last);complete=pool[start:end]
  reap=b'const REAP: Duration = Duration::from_secs(3);';assert pool.count(reap)==pool.count(PIDFD)==1
  executed=driver
  for key,value in [(b'ORIGINAL_REAP_CONSTANT',reap),(b'ORIGINAL_IDENTITY_AND_OWNED_CHILD',complete),(b'ORIGINAL_PIDFD_BLOCK',PIDFD)]:
   assert executed.count(key)==1;executed=executed.replace(key,value)
  original=executed
  for key,value in [(b'ORIGINAL_REAP_CONSTANT',reap),(b'ORIGINAL_IDENTITY_AND_OWNED_CHILD',complete),(b'ORIGINAL_PIDFD_BLOCK',PIDFD)]:
   assert original.count(value)==1;original=original.replace(value,key)
  assert original==driver
  post=capture(runtime/'src/mcp/runtime/ssh_observation_postspawn.rs');assert pin(post)['sha256']==POST
  adapter=capture(source/'pool_postspawn_original_adapter.rs')
  combined=b'\nmod owned_child_reference {\n'+executed+b'\nmod postspawn {\n'+post+b'\n'+adapter+b'\n}\n}\npub(super) fn profile_reference_main()->anyhow::Result<()> {owned_child_reference::run()}\n'
  files,proof=base(runtime,combined,capture,pin)
  tests={}
  for name,target in [('ssh_observation_profile_tests.rs','src/mcp/runtime/ssh_observation_profile_tests.rs'),
    ('ssh_observation_validation_tests.rs','src/mcp/runtime/ssh_observation_validation_tests.rs'),
    ('ssh_observation_postspawn_tests.rs','src/mcp/runtime/profile/owned_child_reference/postspawn/ssh_observation_postspawn_tests.rs')]:
   body=capture(runtime/'src/mcp/runtime'/name);files[target]=body;tests[name]=pin(body)
  proof.update(original_pool=pin(pool),complete_identity_owned_child=pin(complete),original_postspawn=pin(post),original_reap=pin(reap),original_complete_pidfd=pin(PIDFD),
   driver=pin(driver),executed_driver=pin(executed),driver_projection=projection,whole_driver_inverse_exact=True,
   original_builder=pin(raw),executed_builder=pin(text.encode()),builder_edits=[dict(old=o,new=n) for o,n in edits],whole_builder_inverse_exact=True,
   complete_postspawn_module_unchanged=True,complete_original_postspawn_tests_unchanged=True,original_tests=tests,
   transport_adapter=pin(adapter),real_Tokio_Child_and_AsyncMutex=True,fixture_birth_normalization='result birth minus the same fixture actual initial birth; uid/dev/ino/argv are complete unmodified values',
   test_observe_fn_is_explicit=True,production_scheduler_qualified=False,postspawn_behavior_qualified=False,public_pool_qualified=False)
  return files,proof
 m.derive=derive;sys.argv=[str(Path(__file__)),*remaining];m.main()
if __name__=='__main__':sys.dont_write_bytecode=True;main()
