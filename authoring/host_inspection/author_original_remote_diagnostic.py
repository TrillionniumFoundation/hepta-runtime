#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build untouched original remote decoder and process_rpc error observer."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,re,subprocess,time,tomllib
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def module(path,name):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','base-crate','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False);crate=out/'crate';(crate/'src').mkdir(parents=True)
 ssh=(r/'src/mcp/runtime/ssh.rs').read_bytes();operator=(r/'src/mcp/runtime/operator.rs').read_bytes();config=(r/'src/mcp/runtime/config.rs').read_bytes();process=(r/'src/mcp/runtime/process_ops.py').read_bytes()
 assert sha256(ssh).hexdigest()=='4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063'
 assert sha256(operator).hexdigest()=='f9adf20f5cb6bdcfd15f993c1a548c5f35936fc060e0844a22742025b0afcaa3'
 assert sha256(config).hexdigest()=='229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc'
 declarations=module(r/'authoring/host_inspection/author_original_config_projection.py','diag_config')
 extract=module(r/'authoring/host_inspection/author_original_gateway_frontier.py','diag_function')
 types='\n'.join(declarations.declaration(config.decode(),n,k)for n,k in [('Platform','enum'),('ExecutionMode','enum'),('PrivilegedAction','struct'),('NativeJobPin','struct'),('NativeJobEntries','struct'),('HostConfig','struct')])
 decoder=extract.function(ssh.decode().replace('fn decode_remote_json<O: DeserializeOwned>(','fn decode_remote_json('),'decode_remote_json').replace('fn decode_remote_json(','fn decode_remote_json<O: DeserializeOwned>(',1)
 functions={'decode_remote_json':decoder,'process_rpc':extract.function(operator.decode(),'process_rpc'),'shell_quote':extract.function(ssh.decode(),'shell_quote'),'default_action_timeout':extract.function(config.decode(),'default_action_timeout')}
 assert functions['decode_remote_json'] in ssh.decode() and functions['process_rpc'] in operator.decode()
 source=r'''
#![allow(dead_code)]
use anyhow::{anyhow,bail,Context,Result};
use serde::{de::DeserializeOwned,Deserialize,Serialize};
use serde_json::{json,Value};
use std::{collections::BTreeMap,path::PathBuf,process::{Output,ExitStatus},os::unix::process::ExitStatusExt,time::Duration,io::{Read,Write},sync::Mutex};
static OUTPUT:Mutex<Option<Output>>=Mutex::new(None);
async fn run_capture(_host:&HostConfig,_command:&str,_input:&[u8],_timeout:Duration)->Result<Output>{
 Ok(OUTPUT.lock().unwrap().take().context("missing readonly transport observation")?)
}
'''+types+'\n'+'\n'.join(functions.values())+r'''
fn word(v:&[u8],n:usize)->u64{u64::from_le_bytes(v[n..n+8].try_into().unwrap())}
#[tokio::main(flavor="current_thread")]
async fn main()->Result<()>{
 let stdin=std::io::stdin();let mut input=stdin.lock();let stdout=std::io::stdout();let mut output=stdout.lock();
 loop{
  let mut h=[0u8;128];if input.read(&mut h[..1])?==0{break}input.read_exact(&mut h[1..])?;
  assert_eq!(&h[..8],b"HHSDQ001");assert_eq!(word(&h,8),1);
  let mode=word(&h,16);let raw=word(&h,24)as u32 as i32;
  let sizes:[usize;4]=[32,40,48,56].map(|i|word(&h,i).try_into().unwrap());
  let total=sizes.iter().try_fold(0usize,|a,b|a.checked_add(*b)).context("extent")?;
  let mut data=vec![0u8;total];input.read_exact(&mut data)?;
  let target=std::str::from_utf8(&data[..sizes[0]])?;
  let so=&data[sizes[0]..sizes[0]+sizes[1]];let se=&data[sizes[0]+sizes[1]..sizes[0]+sizes[1]+sizes[2]];
  let host:HostConfig=serde_json::from_value(json!({"ssh_target":target,"remote_state_dir":"/state","platform":"linux"}))?;
  let mut diagnostic=String::new();
  let text=match mode{
   1=>String::from_utf8_lossy(so).into_owned(),
   2=>String::from_utf8_lossy(so).trim().to_owned(),
   3|4=>{
    if mode==4{diagnostic=serde_json::from_slice::<Value>(so).unwrap_err().to_string();}
    let value=Output{status:ExitStatus::from_raw(raw),stdout:so.to_vec(),stderr:se.to_vec()};
    format!("{:#}",decode_remote_json::<Value>(&host,value).unwrap_err())
   },
   5=>{
    *OUTPUT.lock().unwrap()=Some(Output{status:ExitStatus::from_raw(raw),stdout:so.to_vec(),stderr:se.to_vec()});
    format!("{:#}",process_rpc(&host,&json!({}),false).await.unwrap_err())
   },
   _=>bail!("observer mode")
  };
  output.write_all(b"HHSDOR01")?;for n in[if mode<=2{0u64}else{1u64},diagnostic.len()as u64,text.len()as u64]{output.write_all(&n.to_le_bytes())?;}
  output.write_all(diagnostic.as_bytes())?;output.write_all(text.as_bytes())?;output.flush()?;
 }
 Ok(())
}
''';(crate/'src/main.rs').write_text(source);(crate/'src/process_ops.py').write_bytes(process)
 toml=(a.base_crate/'Cargo.toml').read_text();assert 'name="hia-host-original-ssh-command"'in toml;toml=toml.replace('name="hia-host-original-ssh-command"','name="hia-host-original-remote-diagnostic"');(crate/'Cargo.toml').write_text(toml)
 lock=(a.base_crate/'Cargo.lock').read_bytes();seeded=lock.decode().replace('name = "hia-host-original-ssh-command"','name = "hia-host-original-remote-diagnostic"');assert seeded!=lock.decode();(crate/'Cargo.lock').write_text(seeded)
 commands=[]
 for label,argv in [('build',['build','--offline','--release']),('locked-build',['build','--offline','--locked','--release'])]:
  cmd=['/home/qq/.cargo/bin/cargo',*argv,'--manifest-path',str(crate/'Cargo.toml')];started=time.monotonic();run=subprocess.run(cmd,capture_output=True,timeout=300);(out/(label+'.stdout')).write_bytes(run.stdout);(out/(label+'.stderr')).write_bytes(run.stderr);commands.append({'argv':cmd,'exit_code':run.returncode,'elapsed_seconds':time.monotonic()-started});assert run.returncode==0,run.stderr.decode()
 original_packages={(v['name'],v['version'],v.get('source'),v.get('checksum'))for v in tomllib.loads((r/'Cargo.lock').read_text())['package']if v.get('source')}
 final_lock=(crate/'Cargo.lock').read_bytes();observed_packages={(v['name'],v['version'],v.get('source'),v.get('checksum'))for v in tomllib.loads(final_lock.decode())['package']if v.get('source')};assert observed_packages<=original_packages
 for rel,raw in [('ssh.rs',ssh),('operator.rs',operator),('config.rs',config),('process_ops.py',process)]:
  assert(r/'src/mcp/runtime'/rel).read_bytes()==raw;(out/('complete-original-'+rel)).write_bytes(raw)
 binary=crate/'target/release/hia-host-original-remote-diagnostic'
 report={'schema':'hepta.runtime.host-remote-diagnostic.original.v1','passed':True,'whole_original_sources':{k:pin(v)for k,v in [('ssh',ssh),('operator',operator),('config',config),('process',process)]},'unchanged_complete_functions':{k:pin(v.encode())for k,v in functions.items()},'only_process_rpc_transport_output_is_fixture':True,'actual_network_not_exercised':True,'dependency_lock':pin(final_lock),'registry_packages_unchanged_subset':True,'binary':dict(path=str(binary),**pin(binary.read_bytes())),'commands':commands}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report['binary']),flush=True)
if __name__=='__main__':main()
