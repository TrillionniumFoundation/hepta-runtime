#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build whole unchanged privileged ledger with actual private files and SHA."""
from pathlib import Path
from hashlib import sha256
import argparse,json,subprocess,time,tomllib
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
OBSERVER=r'''
pub async fn observe(mut q:Value, mode:u64, state:&Path)->Result<(u64,Vec<u8>,Vec<u8>,Vec<u8>,String,String)>{
 let host=q["host"].as_str().context("host")?.to_owned();
 let action=q["action"].as_str().context("action")?.to_owned();
 let key=q["key"].as_str().context("key")?.to_owned();
 let payload=q["payload"].clone();let result=q["result"].clone();
 let op_id=identity(&host,&key)?;let bound=bound_digest(&host,&action,&payload)?;
 q["digest"]=json!(bound);
 if !q["record"].is_null(){
  let record:Record=serde_json::from_value(q["record"].clone())?;
  let path=record_path(state,&op_id)?;write_record(&path,&record)?;
  let actual=read_record(&path)?.context("written original record")?;
  q["record"]=serde_json::to_value(&actual)?;
 }
 let mut normalized=serde_json::to_vec(&q)?;
 let admission=admit(state,&host,&action,&key,&payload).await;
 let answer=match admission{
  Err(error)=>(2,format!("{error:#}").into_bytes(),Vec::new()),
  Ok(Admission::Observed(value))=>(1,serde_json::to_vec(&value)?,Vec::new()),
  Ok(Admission::Entered(entered))=>{
   if mode==0{
    let tuple=serde_json::to_vec(&(&host,&key))?;
    let binding=serde_json::to_vec(&json!({"domain":"hepta.runtime.privileged-operation.v2","host":host,"action":action,"payload":payload}))?;
    (3,tuple,binding)
   }else if mode==1{
    (0,std::fs::read(&entered.path)?,Vec::new())
   }else{
    match entered.complete(result){
     Ok(_)=>(0,std::fs::read(record_path(state,&op_id)?)?,Vec::new()),
     Err(error)=>(2,format!("{error:#}").into_bytes(),Vec::new())
    }
   }
  }
 };
 // Serialize the already typed original Record without another Value parser.
 // The native decision policy does not claim the file's raw Record decoder.
 let _=&mut normalized;
 Ok((answer.0,answer.1,answer.2,normalized,op_id,bound))
}
'''
MAIN=r'''
use anyhow::{Context,Result};
use std::{path::PathBuf,io::{Read,Write}};
mod original;
fn word(b:&[u8],at:usize)->u64{u64::from_le_bytes(b[at..at+8].try_into().unwrap())}
#[tokio::main(flavor="current_thread")]
async fn main()->Result<()>{
 let root=PathBuf::from(std::env::args_os().nth(1).context("private filesystem root")?);std::fs::create_dir(&root)?;
 let stdin=std::io::stdin();let mut input=stdin.lock();let stdout=std::io::stdout();let mut output=stdout.lock();let mut sequence=0u64;
 loop{
  let mut h=[0u8;64];if input.read(&mut h[..1])?==0{break}input.read_exact(&mut h[1..])?;
  assert_eq!(&h[..8],b"HPDLQ001");assert_eq!(word(&h,8),1);let mode=word(&h,24);assert!(mode<=2);
  let mut raw=vec![0u8;word(&h,16).try_into()?];input.read_exact(&mut raw)?;
  let q:serde_json::Value=serde_json::from_slice(&raw)?;let state=root.join(sequence.to_string());sequence+=1;
  let(status,first,second,canonical,identity,digest)=original::observe(q,mode,&state).await?;
  output.write_all(b"HPDLOR01")?;
  for n in[status,first.len()as u64,second.len()as u64,canonical.len()as u64,identity.len()as u64,digest.len()as u64,0]{output.write_all(&n.to_le_bytes())?;}
  for bytes in[first.as_slice(),second.as_slice(),canonical.as_slice(),identity.as_bytes(),digest.as_bytes()]{output.write_all(bytes)?;}
  output.flush()?;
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
 (crate/'Cargo.toml').write_text(toml.replace('hia-host-original-ssh-capture','hia-host-original-privileged-ledger'))
 (crate/'Cargo.lock').write_text(lock.replace('hia-host-original-ssh-capture','hia-host-original-privileged-ledger'))
 commands=[]
 for label,argv in [('build',['build','--offline','--release']),('locked-build',['build','--offline','--locked','--release'])]:
  cmd=['/home/qq/.cargo/bin/cargo',*argv,'--manifest-path',str(crate/'Cargo.toml')];start=time.monotonic();run=subprocess.run(cmd,capture_output=True,timeout=300);(out/(label+'.stdout')).write_bytes(run.stdout);(out/(label+'.stderr')).write_bytes(run.stderr);commands.append({'argv':cmd,'exit_code':run.returncode,'elapsed_seconds':time.monotonic()-start});assert run.returncode==0,run.stderr.decode()
 before={(v['name'],v['version'],v.get('source'),v.get('checksum'))for v in tomllib.loads((r/'Cargo.lock').read_text())['package']if v.get('source')}
 final_lock=(crate/'Cargo.lock').read_bytes();after={(v['name'],v['version'],v.get('source'),v.get('checksum'))for v in tomllib.loads(final_lock.decode())['package']if v.get('source')};assert after<=before
 assert(r/'src/mcp/runtime/privileged_ledger.rs').read_bytes()==original
 assert(crate/'src/original.rs').read_bytes()==original+b'\n'+OBSERVER.encode()
 binary=crate/'target/release/hia-host-original-privileged-ledger'
 report={'schema':'hepta.runtime.host-privileged-ledger.original.v1','passed':True,'complete_original_ledger':pin(original),'appended_observation_only':pin(OBSERVER.encode()),'entry_source':pin(MAIN.encode()),'original_admit_complete_read_write_sha_and_shards_unchanged':True,'actual_private_filesystem_used':True,'record_decoder_is_original_only':True,'dependency_lock':pin(final_lock),'registry_packages_unchanged_subset':True,'binary':dict(path=str(binary),**pin(binary.read_bytes())),'commands':commands}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report['binary']),flush=True)
if __name__=='__main__':main()
