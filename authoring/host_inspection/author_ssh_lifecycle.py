#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the whole frozen thirteen-case fixture to the new general SSH owner."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,os,re,subprocess,time,tomllib
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','source','owner','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;s=a.source;out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 assert sha256((s/'SOURCE_MANIFEST.json').read_bytes()).hexdigest()=='0d6ff4423b778eb2aa8d57d1df3a9affcb105f723114ad1ef89cf14d116bf32a'
 sources={q.relative_to(s).as_posix():pin(q.read_bytes())for q in sorted(s.rglob('*'))if q.is_file()};commands=[]
 def run(label,argv,limit=300):
  start=time.monotonic();q=subprocess.run([str(x)for x in argv],cwd=out,capture_output=True,timeout=limit)
  (out/(label+'.stdout')).write_bytes(q.stdout);(out/(label+'.stderr')).write_bytes(q.stderr)
  commands.append({'label':label,'argv':[str(x)for x in argv],'exit_code':q.returncode,'elapsed_seconds':time.monotonic()-start})
  assert q.returncode==0,(label,q.stderr.decode());return q.stdout
 version=run('rust-version',['/home/qq/.cargo/bin/rustc','+1.95.0','--version','--verbose'],30);assert version.startswith(b'rustc 1.95.0 ')
 crate=out/'reference';mod=crate/'src/mcp/runtime/ssh';mod.mkdir(parents=True)
 for name in ['ssh_direct.rs','ssh_direct_tests.rs','ssh_direct_entry_tests.rs']:
  raw=(r/'src/mcp/runtime'/name).read_bytes();assert raw==(s/'reference'/name).read_bytes();(mod/name).write_bytes(raw)
 old_tests=(mod/'ssh_direct_tests.rs').read_bytes();extension=b'\n#[path = "qualification_domain.rs"]\nmod qualification_domain;\n'
 (mod/'ssh_direct_tests.rs').write_bytes(old_tests+extension);(mod/'qualification_domain.rs').write_bytes((s/'fixture/original_domain.rs').read_bytes())
 old_ssh=(s/'reference/ssh.rs').read_text();begin=old_ssh.index('async fn read_bounded(');end=old_ssh.index('\npub async fn run_capture(',begin);bounded=old_ssh[begin:end]
 assert bounded in(r/'src/mcp/runtime/ssh.rs').read_text()
 header='// Copyright 2026 Muvon Un Limited\n// SPDX-License-Identifier: Apache-2.0\n'
 wrappers={'src/lib.rs':header+'//! Exact target direct-SSH original test reference.\npub mod mcp;\n',
 'src/mcp/mod.rs':header+'//! Original module hierarchy for the unchanged parent-death test.\npub mod runtime;\n',
 'src/mcp/runtime/mod.rs':header+'//! Runtime transport reference only.\npub mod ssh;\n',
 'src/mcp/runtime/ssh/mod.rs':header+'//! Unchanged bounded stream reader surrounding the complete direct owner.\nuse anyhow::{bail, Result};\nuse tokio::io::{AsyncRead, AsyncReadExt};\nconst MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;\n#[path = "ssh_direct.rs"]\nmod direct;\n'+bounded}
 for path,text in wrappers.items():(crate/path).write_text(text)
 original_lock=(s/'reference/target-Cargo.lock').read_bytes();packages=tomllib.loads(original_lock.decode())['package']
 def version(name):
  values=[x['version']for x in packages if x['name']==name and x.get('source','').startswith('registry+')];assert len(values)==1;return values[0]
 versions={name:version(name)for name in ['anyhow','tokio','tokio-util','serde_json','libc','tempfile']}
 cargo='''[package]
name = "hepta-ssh-direct-original-reference"
version = "0.1.0"
edition = "2021"
rust-version = "1.95"
license = "Apache-2.0"
[dependencies]
anyhow = "={anyhow}"
tokio = {{ version = "={tokio}", features = ["rt-multi-thread", "macros", "process", "fs", "sync", "signal", "io-std", "io-util", "net", "time"] }}
tokio-util = {{ version = "={tokio-util}", features = ["codec"] }}
serde_json = {{ version = "={serde_json}", features = ["float_roundtrip", "raw_value"] }}
libc = "={libc}"
[dev-dependencies]
tempfile = "={tempfile}"
[profile.dev]
opt-level = 1
debug = true
overflow-checks = true
'''.format(**versions)
 (crate/'Cargo.toml').write_text(cargo)
 root='[[package]]\nname = "hepta-ssh-direct-original-reference"\nversion = "0.1.0"\ndependencies = [\n'+''.join(' "'+x+'",\n'for x in versions)+']\n'
 seeded,count=re.subn(r'\[\[package\]\]\nname = "hepta-runtime"\n.*?(?=\n\[\[package\]\]|\Z)',lambda unused:root,original_lock.decode(),flags=re.S);assert count==1
 (crate/'Cargo.lock').write_text(seeded)
 run('original-build',['/home/qq/.cargo/bin/cargo','+1.95.0','test','--offline','--manifest-path',crate/'Cargo.toml','--no-run','--message-format=json'],300)
 locked=run('original-locked-build',['/home/qq/.cargo/bin/cargo','+1.95.0','test','--offline','--locked','--manifest-path',crate/'Cargo.toml','--no-run','--message-format=json'],300)
 registry={(x['name'],x['version'],x.get('source'),x.get('checksum'))for x in packages if x.get('source')}
 derived=(crate/'Cargo.lock').read_bytes();new_registry={(x['name'],x['version'],x.get('source'),x.get('checksum'))for x in tomllib.loads(derived.decode())['package']if x.get('source')};assert new_registry<=registry
 executables=[]
 for line in locked.splitlines():
  value=json.loads(line)
  if value.get('reason')=='compiler-artifact'and value.get('profile',{}).get('test')and value.get('executable'):executables.append(Path(value['executable']))
 assert len(executables)==1
 fixtures=out/'fixtures';fixtures.mkdir()
 for name in ['child.c','harness.c']:(fixtures/name).write_bytes((s/'fixture'/name).read_bytes())
 run('native-child-build',['gcc','-std=c11','-O2','-static','-no-pie','-fno-stack-protector','-Wall','-Wextra','-Werror','-o',fixtures/'child-fixture',fixtures/'child.c'],180)
 run('native-harness-build',['gcc','-std=c11','-O2','-static','-no-pie','-fno-stack-protector','-Wall','-Wextra','-Werror','-pthread','-Wl,-z,noexecstack','-o',fixtures/'native-harness',fixtures/'harness.c',a.owner],180)
 assert sources=={q.relative_to(s).as_posix():pin(q.read_bytes())for q in sorted(s.rglob('*'))if q.is_file()}
 assert(mod/'ssh_direct_tests.rs').read_bytes()==old_tests+extension
 report={'schema':'hepta.runtime.host-general-ssh.frozen-lifecycle.build.v1','passed':True,'complete_original_sources':sources,'historical_commit':'dd17b0e5403fa53f0d009d9547393850129eea51','complete_direct_owner_and_test_support_equal_current_f398':True,'old_test_prefix_unchanged':True,'rustc':pin((out/'rust-version.stdout').read_bytes()),'derived_lock':pin(derived),'all_registry_packages_within_original':True,'original_executable':str(executables[0]),'original_executable_pin':pin(executables[0].read_bytes()),'selector':'mcp::runtime::ssh::direct::tests::qualification_domain::frozen_lifecycle_probe','fixtures':{n:pin((fixtures/n).read_bytes())for n in ['native-harness','child-fixture']},'new_general_owner':pin(a.owner.read_bytes()),'commands':commands,'applications_executed':0,'original_ci_build_recipe_executed':False,'elapsed_seconds':time.monotonic()-started}
 (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'passed':True,'original_executable':report['original_executable'],'fixtures':report['fixtures'],'elapsed_seconds':report['elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
