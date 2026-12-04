#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build complete original direct-owner and capture functions as a live oracle."""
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
 config=(r/'src/mcp/runtime/config.rs').read_bytes();ssh=(r/'src/mcp/runtime/ssh.rs').read_bytes();direct=(r/'src/mcp/runtime/ssh_direct.rs').read_bytes();lock=(r/'Cargo.lock').read_bytes()
 assert pin(config)=={'bytes':29552,'sha256':'229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc'}
 assert pin(ssh)=={'bytes':24240,'sha256':'4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063'}
 assert pin(lock)=={'bytes':90202,'sha256':'b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823'}
 original_blob=subprocess.run(['git','show','f3986ecaa99efcd38c99728113cc3406167ffbb3:src/mcp/runtime/ssh_direct.rs'],cwd=r,capture_output=True,check=True).stdout
 assert direct==original_blob
 declaration=module(r/'authoring/host_inspection/author_original_config_projection.py','capture_config')
 original=module(r/'authoring/host_inspection/author_original_gateway_frontier.py','capture_function')
 types='\n'.join(declaration.declaration(config.decode(),n,k)for n,k in [('Platform','enum'),('ExecutionMode','enum'),('PrivilegedAction','struct'),('NativeJobPin','struct'),('NativeJobEntries','struct'),('HostConfig','struct')])
 def complete_function(name):
  text=ssh.decode();m=re.search(r'(?m)^(?:pub(?:\([^)]*\))? )?(?:async )?fn '+re.escape(name)+r'(<[^>\n]+>)\(',text)
  if m:
   projected=text[:m.start(1)]+text[m.end(1):]
   result=original.function(projected,name).replace('fn '+name+'(','fn '+name+m.group(1)+'(',1)
  else:result=original.function(text,name)
  assert result in text
  return result
 functions={n:complete_function(n) for n in ['ssh_base','read_bounded','run_capture','run_capture_until','run_capture_until_with_entry','capture_prepared']}
 text=r'''
#![allow(dead_code)]
use anyhow::{anyhow,bail,Context,Result};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{collections::BTreeMap,path::PathBuf,process::Stdio,os::unix::process::ExitStatusExt,time::Duration};
use tokio::io::{AsyncRead,AsyncReadExt};
use tokio::process::Command;
const MAX_CAPTURE_BYTES:usize=8*1024*1024;
mod direct;
'''+types+original.function(config.decode(),'default_action_timeout')+'\n'.join(functions.values())+r'''
#[tokio::main]
async fn main()->Result<()>{
 let path=PathBuf::from(std::env::args_os().nth(1).context("case path")?);
 let raw=std::fs::read(path.join("request.json"))?;
 let value:Value=serde_json::from_slice(&raw)?;
 let host:HostConfig=serde_json::from_value(json!({"ssh_target":value["target"],"remote_state_dir":"/state","platform":"linux"}))?;
 let remote=value["remote"].as_str().context("remote string")?;
 let input=std::fs::read(path.join("input.bin"))?;
 let guard=direct::start()?;
 let began=std::time::Instant::now();
 let outcome=run_capture(&host,remote,&input,Duration::from_nanos(value["timeout_ns"].as_u64().context("timeout")?)).await;
 let elapsed_ns=began.elapsed().as_nanos().to_string();
 let answer=match outcome {
  Ok(value)=>{
   std::fs::write(path.join("stdout.bin"),&value.stdout)?;
   std::fs::write(path.join("stderr.bin"),&value.stderr)?;
   json!({"kind":0,"raw_status":value.status.into_raw(),"stdout_bytes":value.stdout.len(),"stderr_bytes":value.stderr.len(),"error":null})
  },
  Err(error)=>{
   std::fs::write(path.join("stdout.bin"),b"")?;
   std::fs::write(path.join("stderr.bin"),b"")?;
   json!({"kind":1,"raw_status":null,"stdout_bytes":0,"stderr_bytes":0,"error":format!("{error:#}")})
  }
 };
 let joined=guard.shutdown().await;
 let result=json!({"result":answer,"elapsed_ns":elapsed_ns,"shutdown":match joined {Ok(())=>json!({"ok":true}),Err(e)=>json!({"ok":false,"error":format!("{e:#}")})}});
 std::fs::write(path.join("original-result.json"),serde_json::to_vec_pretty(&result)?)?;
 println!("{}",serde_json::to_string(&result)?);
 Ok(())
}
'''
 (crate/'src/main.rs').write_text(text);(crate/'src/direct.rs').write_bytes(direct)
 toml=(a.base_crate/'Cargo.toml').read_text().replace('name="hia-host-original-params"','name="hia-host-original-ssh-capture"').replace('"rt-multi-thread", "macros", "sync", "time"','"rt-multi-thread", "macros", "sync", "time", "process", "io-util"')
 toml+='\nlibc={version="=0.2.189"}\ntokio-util={version="=0.7.19",features=["rt"]}\n'
 (crate/'Cargo.toml').write_text(toml)
 root='[[package]]\nname = "hia-host-original-ssh-capture"\nversion = "0.0.0"\ndependencies = [\n'+''.join(' "'+x+'",\n' for x in ['anyhow','libc','num-bigint 0.5.1','rmcp','serde','serde_json','sha2','tokio','tokio-util'])+']\n'
 seeded,count=re.subn(r'\[\[package\]\]\nname = "hepta-runtime"\n.*?(?=\n\[\[package\]\]|\Z)',lambda unused:root,lock.decode(),flags=re.S);assert count==1
 (crate/'Cargo.lock').write_text(seeded);(out/'complete-original.Cargo.lock').write_bytes(lock);commands=[]
 for label,argv in [('build',['build','--offline','--release']),('locked-build',['build','--offline','--locked','--release'])]:
  cmd=['/home/qq/.cargo/bin/cargo',*argv,'--manifest-path',str(crate/'Cargo.toml')];start=time.monotonic();run=subprocess.run(cmd,capture_output=True,timeout=300);(out/(label+'.stdout')).write_bytes(run.stdout);(out/(label+'.stderr')).write_bytes(run.stderr);commands.append({'argv':cmd,'exit_code':run.returncode,'elapsed_seconds':time.monotonic()-start});assert run.returncode==0,run.stderr.decode()
 old_packages={(x['name'],x['version'],x.get('source'),x.get('checksum'))for x in tomllib.loads(lock.decode())['package']if x.get('source')}
 result_lock=(crate/'Cargo.lock').read_bytes();new_packages={(x['name'],x['version'],x.get('source'),x.get('checksum'))for x in tomllib.loads(result_lock.decode())['package']if x.get('source')}
 assert new_packages<=old_packages
 binary=crate/'target/release/hia-host-original-ssh-capture'
 for name,raw in [('config.rs',config),('ssh.rs',ssh),('ssh_direct.rs',direct)]:
  assert(r/'src/mcp/runtime'/name).read_bytes()==raw;(out/('complete-original-'+name)).write_bytes(raw)
 report={'schema':'hepta.runtime.host-ssh-capture.original.v1','passed':True,'whole_original_sources':{'config':pin(config),'ssh':pin(ssh),'direct':pin(direct)},'unchanged_complete_functions':{n:pin(s.encode())for n,s in functions.items()},'whole_direct_source_unchanged':True,'no_custody_mock':True,'dependency_lock':pin(result_lock),'all_registry_packages_unchanged_subset':True,'binary':dict(path=str(binary),**pin(binary.read_bytes())),'commands':commands}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report['binary']),flush=True)
if __name__=='__main__':main()
