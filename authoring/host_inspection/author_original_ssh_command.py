#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe the complete original ssh_base and capture Command preparation."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,re,subprocess,time,tomllib
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def module(path,name):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','base-crate','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False);crate=out/'crate';(crate/'src').mkdir(parents=True)
 config=(r/'src/mcp/runtime/config.rs').read_bytes();ssh=(r/'src/mcp/runtime/ssh.rs').read_bytes()
 assert pin(config)=={'bytes':29552,'sha256':'229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc'}
 assert pin(ssh)=={'bytes':24240,'sha256':'4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063'}
 declaration=module(r/'authoring/host_inspection/author_original_config_projection.py','original_command_config_declarations')
 original=module(r/'authoring/host_inspection/author_original_gateway_frontier.py','original_command_function_source')
 types='\n'.join(declaration.declaration(config.decode(),n,k)for n,k in [('Platform','enum'),('ExecutionMode','enum'),('PrivilegedAction','struct'),('NativeJobPin','struct'),('NativeJobEntries','struct'),('HostConfig','struct')])
 base=original.function(ssh.decode(),'ssh_base');capture=original.function(ssh.decode(),'run_capture_until');begin=capture.index('\tlet mut command = ssh_base(host);');end=capture.index('\n\tdirect::capture(',begin);prepare=capture[begin:end]
 text=r'''
#![allow(dead_code)]
use anyhow::{anyhow,bail,Result};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{collections::BTreeMap,path::PathBuf,process::Stdio,os::unix::ffi::OsStrExt,io::{self,BufRead,Write}};
use tokio::process::Command;
'''+types+original.function(config.decode(),'default_action_timeout')+base+r'''
fn main()->Result<()>{
 let binary=std::env::args().any(|x|x=="--binary");
 for line in io::stdin().lock().lines(){
  let value:Value=serde_json::from_str(&line?)?;
  let configured:HostConfig=serde_json::from_value(json!({"ssh_target":value["target"],"remote_state_dir":"/state","platform":"linux"}))?;
  let host=&configured;let remote_command=value["remote"].as_str().unwrap();
'''+prepare+r'''
  let c=command.as_std();
  let program=c.get_program().as_bytes().to_vec();
  let args:Vec<Vec<u8>>=c.get_args().map(|s|s.as_bytes().to_vec()).collect();
  let unchanged_environment=c.get_envs().next().is_none();
  if binary {
   let mut out=io::stdout().lock();
   out.write_all(b"HHSOR001")?;
   out.write_all(&(program.len() as u64).to_le_bytes())?;
   out.write_all(&(args.len() as u64).to_le_bytes())?;
   out.write_all(&(unchanged_environment as u64).to_le_bytes())?;
   out.write_all(&program)?;
   for value in &args {out.write_all(&(value.len() as u64).to_le_bytes())?;out.write_all(value)?;}
   out.flush()?;
  } else {
   println!("{}",serde_json::to_string(&json!({"program":program,"args":args,"no_environment_overrides":unchanged_environment}))?);
  }
 }
 Ok(())
}
'''
 (crate/'src/main.rs').write_text(text);toml=(a.base_crate/'Cargo.toml').read_text();assert toml.count('name="hia-host-original-params"')==1
 toml=toml.replace('name="hia-host-original-params"','name="hia-host-original-ssh-command"').replace('"rt-multi-thread", "macros", "sync", "time"','"rt-multi-thread", "macros", "sync", "time", "process", "io-util"')
 (crate/'Cargo.toml').write_text(toml);rows=[]
 original_lock=(r/'Cargo.lock').read_bytes()
 assert pin(original_lock)=={'bytes':90202,'sha256':'b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823'}
 (out/'complete-original.Cargo.lock').write_bytes(original_lock)
 root=re.search(r'\[\[package\]\]\nname = "hia-host-original-params"\n.*?(?=\n\[\[package\]\]|\Z)',(a.base_crate/'Cargo.lock').read_text(),re.S).group()
 root=root.replace('name = "hia-host-original-params"','name = "hia-host-original-ssh-command"').replace(' "num-bigint",',' "num-bigint 0.5.1",')
 seeded,count=re.subn(r'\[\[package\]\]\nname = "hepta-runtime"\n.*?(?=\n\[\[package\]\]|\Z)',lambda unused:root,original_lock.decode(),flags=re.S)
 assert count==1
 (crate/'Cargo.lock').write_text(seeded)
 for label,argv in [('build',['build','--offline','--release']),('locked-build',['build','--offline','--locked','--release'])]:
  cmd=['/home/qq/.cargo/bin/cargo',*argv,'--manifest-path',str(crate/'Cargo.toml')];start=time.monotonic();run=subprocess.run(cmd,capture_output=True,timeout=300);(out/(label+'.stdout')).write_bytes(run.stdout);(out/(label+'.stderr')).write_bytes(run.stderr);rows.append({'argv':cmd,'exit_code':run.returncode,'elapsed_seconds':time.monotonic()-start});assert run.returncode==0,run.stderr.decode()
 old_packages={(x['name'],x['version'],x.get('source'),x.get('checksum')) for x in tomllib.loads(original_lock.decode())['package'] if x.get('source')}
 result_lock=(crate/'Cargo.lock').read_bytes()
 new_packages={(x['name'],x['version'],x.get('source'),x.get('checksum')) for x in tomllib.loads(result_lock.decode())['package'] if x.get('source')}
 assert new_packages<=old_packages,(new_packages-old_packages)
 assert (r/'Cargo.lock').read_bytes()==original_lock
 binary=crate/'target/release/hia-host-original-ssh-command'
 report={'passed':True,'whole_original_config_source':pin(config),'whole_original_ssh_source':pin(ssh),'complete_original_ssh_base':pin(base.encode()),'complete_original_capture_preparation':pin(prepare.encode()),'original_ssh_base_unchanged':True,'original_capture_preparation_unchanged':True,'binary':dict(path=str(binary),**pin(binary.read_bytes())),'source':pin(text.encode()),'commands':rows,'network_session_qualified':False,'original_dependency_lock':pin(original_lock),'result_dependency_lock':pin(result_lock),'all_registry_packages_unchanged_subset_of_original':True}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report['binary']),flush=True)
if __name__=='__main__':main()
