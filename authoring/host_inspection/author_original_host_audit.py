#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain the full original audit reference and add only a caller observation."""
from pathlib import Path
from hashlib import sha256
import argparse,json,subprocess,time
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);crate=a.output/'crate';(crate/'src/bin').mkdir(parents=True)
 original=a.runtime/'tests/hia_native/jobs_audit_event/append_reference';records=[]
 for name in ['Cargo.toml','Cargo.lock','SOURCE.json','src/main.rs','src/original.rs','src/namespace_version.rs']:
  raw=(original/name).read_bytes();target=crate/name;target.write_bytes(raw);records.append({'path':str(original/name),**pin(raw)})
 raw=(crate/'src/original.rs').read_bytes();assert sha256(raw).hexdigest()=='99b7f3e53f8569c79d6d77792675d530b6d067c4bd5f8e668b9f2d7b573956a5'
 text=raw.decode();start=text.index('pub fn capture(');end=text.index('\npub fn reset()',start);capture=text[start:end]
 before='pub fn capture(root: &Path, host: &str, subject: &str, fail_sync: &str) -> Value {'
 after='pub fn capture_host(root: &Path, action: &str, host: &str, subject: &str, outcome: &Value, fail_sync: &str) -> Value {'
 oldargs='"native_binary_write", host, subject, &json!({"op":"write"})';newargs='action, host, subject, outcome'
 assert capture.count(before)==capture.count(oldargs)==1
 changed=capture.replace(before,after).replace(oldargs,newargs);assert changed.replace(after,before).replace(newargs,oldargs)==capture
 extended=raw+b'\n'+changed.encode()+b'\n';(crate/'src/original.rs').write_bytes(extended);assert extended[:len(raw)]==raw
 observer=r'''
use std::{io::{self,BufRead},path::Path};
use serde_json::{Value,json};
#[path="../original.rs"]mod original;
#[path="../namespace_version.rs"]mod namespace_version;
fn main()->anyhow::Result<()>{
 for line in io::stdin().lock().lines(){
  let v:Value=serde_json::from_str(&line?)?;
  let r=if v["reset"].as_bool()==Some(true){original::reset();json!({"reset":true})}else{
   original::capture_host(Path::new(v["root"].as_str().unwrap()),v["action"].as_str().unwrap(),v["host"].as_str().unwrap(),v["subject"].as_str().unwrap(),&v["outcome"],v["fail_sync"].as_str().unwrap_or(""))
  };
  println!("{}",serde_json::to_string(&r)?);
 }
 Ok(())
}
'''
 (crate/'src/bin/host-audit-original.rs').write_text(observer)
 before_cargo={n:pin((crate/n).read_bytes())for n in ['Cargo.toml','Cargo.lock']};cmd=['/home/qq/.cargo/bin/cargo','build','--offline','--locked','--release','--bins','--manifest-path',str(crate/'Cargo.toml')]
 start=time.monotonic();run=subprocess.run(cmd,capture_output=True,timeout=300);(a.output/'build.stdout').write_bytes(run.stdout);(a.output/'build.stderr').write_bytes(run.stderr);assert run.returncode==0,run.stderr.decode()
 assert before_cargo=={n:pin((crate/n).read_bytes())for n in before_cargo}
 for row in records:assert pin(Path(row['path']).read_bytes())=={k:row[k]for k in ['bytes','sha256']}
 result={'passed':True,'whole_original_source_retained':True,'caller_observation_inverse_exact':True,'original_files':records,'original_main_unchanged':True,'cloned_complete_observer':pin(changed.encode()),'binaries':{n:dict(path=str(crate/'target/release'/n),**pin((crate/'target/release'/n).read_bytes()))for n in ['jobs-audit-append-original','host-audit-original']},'cargo':before_cargo,'elapsed_seconds':time.monotonic()-start}
 (a.output/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result['binaries']),flush=True)
if __name__=='__main__':main()
