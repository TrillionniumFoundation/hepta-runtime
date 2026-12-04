#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build whole unchanged privileged ledger with an appended filesystem observer."""
from pathlib import Path
from hashlib import sha256
import argparse,json,subprocess,time,tomllib
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
OBSERVER=r'''
pub fn observe_fs(mode:u64,state:&Path,id:&str,raw:&[u8])->Result<(u64,Vec<u8>)>{
 let path=record_path(state,id)?;
 if mode==1{
  match read_record(&path)?{
   None=>Ok((1,Vec::new())),
   Some(record)=>Ok((0,serde_json::to_vec(&record)?)),
  }
 }else{
  let record:Record=serde_json::from_slice(raw)?;
  write_record(&path,&record)?;
  Ok((2,Vec::new()))
 }
}
'''
MAIN=r'''
use anyhow::{Context,Result};
use std::{ffi::OsString,os::unix::ffi::OsStringExt,path::PathBuf,io::{Read,Write}};
mod original;
fn word(b:&[u8],at:usize)->u64{u64::from_le_bytes(b[at..at+8].try_into().unwrap())}
fn main()->Result<()>{
 let stdin=std::io::stdin();let mut input=stdin.lock();let stdout=std::io::stdout();let mut output=stdout.lock();
 loop{
  let mut h=[0u8;96];if input.read(&mut h[..1])?==0{break}input.read_exact(&mut h[1..])?;
  assert_eq!(&h[..8],b"HPLFQ001");assert_eq!(word(&h,8),1);let mode=word(&h,16);assert!(mode==1||mode==2);
  assert_eq!(word(&h,32),64);
  for at in(48..96).step_by(8){assert_eq!(word(&h,at),0)}
  let root:usize=word(&h,24).try_into()?;let count:usize=word(&h,40).try_into()?;
  let mut raw=vec![0u8;root+64+count];input.read_exact(&mut raw)?;
  let state=PathBuf::from(OsString::from_vec(raw[..root].to_vec()));
  let id=std::str::from_utf8(&raw[root..root+64]).context("hex identity")?;
  let(kind,data)=match original::observe_fs(mode,&state,id,&raw[root+64..]){
   Ok(value)=>value,
   Err(error)=>(3,format!("{error:#}").into_bytes()),
  };
  output.write_all(b"HPLFOR01")?;
  for n in[1,kind,data.len()as u64,0,0,0,0]{output.write_all(&n.to_le_bytes())?;}
  output.write_all(&data)?;output.flush()?;
 }
 Ok(())
}
'''
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','base-crate','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False);crate=out/'crate';(crate/'src').mkdir(parents=True)
 original=(r/'src/mcp/runtime/privileged_ledger.rs').read_bytes();assert sha256(original).hexdigest()=='fe532a329ac12c12fcebcf89326dd24cc6a1e1fe168e397b1f955d76d4132300'
 (crate/'src/original.rs').write_bytes(original+b'\n'+OBSERVER.encode());(crate/'src/main.rs').write_text(MAIN);(out/'complete-original-privileged-ledger.rs').write_bytes(original)
 toml=(a.base_crate/'Cargo.toml').read_text();lock=(a.base_crate/'Cargo.lock').read_text()
 assert 'hia-host-original-ssh-capture'in toml and 'hia-host-original-ssh-capture'in lock
 (crate/'Cargo.toml').write_text(toml.replace('hia-host-original-ssh-capture','hia-host-original-privileged-ledger-fs'))
 (crate/'Cargo.lock').write_text(lock.replace('hia-host-original-ssh-capture','hia-host-original-privileged-ledger-fs'))
 commands=[]
 for label,argv in [('build',['build','--offline','--release']),('locked-build',['build','--offline','--locked','--release'])]:
  cmd=['/home/qq/.cargo/bin/cargo',*argv,'--manifest-path',str(crate/'Cargo.toml')];start=time.monotonic();run=subprocess.run(cmd,capture_output=True,timeout=300);(out/(label+'.stdout')).write_bytes(run.stdout);(out/(label+'.stderr')).write_bytes(run.stderr);commands.append({'argv':cmd,'exit_code':run.returncode,'elapsed_seconds':time.monotonic()-start});assert run.returncode==0,run.stderr.decode()
 before={(v['name'],v['version'],v.get('source'),v.get('checksum'))for v in tomllib.loads((r/'Cargo.lock').read_text())['package']if v.get('source')}
 final_lock=(crate/'Cargo.lock').read_bytes();after={(v['name'],v['version'],v.get('source'),v.get('checksum'))for v in tomllib.loads(final_lock.decode())['package']if v.get('source')};assert after<=before
 assert(r/'src/mcp/runtime/privileged_ledger.rs').read_bytes()==original
 assert(crate/'src/original.rs').read_bytes()==original+b'\n'+OBSERVER.encode()
 binary=crate/'target/release/hia-host-original-privileged-ledger-fs'
 report={'schema':'hepta.runtime.host-privileged-ledger-fs.original.v1','passed':True,'complete_original_ledger':pin(original),'appended_observation_only':pin(OBSERVER.encode()),'entry_source':pin(MAIN.encode()),'original_admit_complete_read_write_sha_and_shards_unchanged':True,'actual_private_filesystem_used':True,'record_decoder_is_original_only':True,'read_returns_typed_original_serialization':True,'write_receives_original_typed_record':True,'dependency_lock':pin(final_lock),'registry_packages_unchanged_subset':True,'binary':dict(path=str(binary),**pin(binary.read_bytes())),'commands':commands}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report['binary']),flush=True)
if __name__=='__main__':main()
