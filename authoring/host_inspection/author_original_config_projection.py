#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build a qualification observer from every unchanged original HostConfig field."""
from pathlib import Path
from hashlib import sha256
import argparse,json,subprocess,time
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def declaration(source,name,kind="struct"):
 marker="pub "+kind+" "+name+" "
 start=source.index(marker)
 start=source.rfind("#[derive(",0,start)
 opening=source.index("{",source.index(marker,start))
 depth=1;at=opening+1
 while depth:
  if source[at]=="{":depth+=1
  elif source[at]=="}":depth-=1
  at+=1
 return source[start:at]+"\n"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','oracle-crate','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 source=a.runtime/'src/mcp/runtime/config.rs';raw=source.read_bytes()
 assert pin(raw)=={'bytes':29552,'sha256':'229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc'}
 text=raw.decode();parts=[];records=[]
 for name,kind in [('Platform','enum'),('ExecutionMode','enum'),('PrivilegedAction','struct'),('NativeJobPin','struct'),('NativeJobEntries','struct'),('HostConfig','struct')]:
  body=declaration(text,name,kind);assert body in text;parts.append(body);records.append({'name':name,'kind':kind,**pin(body.encode())})
 begin=text.index('fn default_action_timeout() -> u64 {');end=text.index('\n}\n',begin)+3;body=text[begin:end];parts.append(body);records.append({'name':'default_action_timeout','kind':'fn',**pin(body.encode())})
 main=r"""
fn main(){
 use std::io::{self,BufRead};
 for line in io::stdin().lock().lines(){
  let text=line.unwrap();
  let request:serde_json::Value=serde_json::from_str(&text).unwrap();
  let result=match serde_json::from_str::<serde_json::Value>(request["text"].as_str().unwrap()){
   Err(e)=>serde_json::json!({"value_error":e.to_string()}),
   Ok(value)=>match serde_json::from_value::<HostConfig>(value){
    Err(e)=>serde_json::json!({"typed_error":e.to_string()}),
    Ok(host)=>serde_json::json!({
     "platform":match host.platform{Platform::Linux=>0u64,Platform::Macos=>1u64},
     "execution_mode":match host.execution_mode{ExecutionMode::Isolated=>0u64,ExecutionMode::Operator=>1u64},
     "allow_execute":u64::from(host.allow_execute),
     "ssh_target":host.ssh_target,
     "remote_state_dir":host.remote_state_dir,
     "complete_normalized_host":serde_json::to_value(&host).unwrap()
    })
   }
  };
  println!("{}",serde_json::to_string(&result).unwrap());
 }
}
"""
 observer='// Qualification only: complete unchanged original declarations.\nuse serde::{Deserialize,Serialize};\nuse std::collections::BTreeMap;\n'+'\n'.join(parts)+main
 (a.output/'observer.rs').write_text(observer);(a.output/'original-config.rs').write_bytes(raw)
 destination=a.oracle_crate/'src/bin/hia-host-original-config-projection.rs';destination.parent.mkdir(exist_ok=True)
 assert not destination.exists();destination.write_text(observer)
 cargo_before={name:pin((a.oracle_crate/name).read_bytes()) for name in ['Cargo.toml','Cargo.lock']}
 cmd=['/home/qq/.cargo/bin/cargo','build','--offline','--locked','--release','--manifest-path',str(a.oracle_crate/'Cargo.toml'),'--bin','hia-host-original-config-projection']
 run=subprocess.run(cmd,capture_output=True,timeout=300)
 (a.output/'build.stdout').write_bytes(run.stdout);(a.output/'build.stderr').write_bytes(run.stderr)
 assert run.returncode==0,run.stderr.decode()
 binary=a.oracle_crate/'target/release/hia-host-original-config-projection';assert binary.is_file()
 assert cargo_before=={name:pin((a.oracle_crate/name).read_bytes()) for name in cargo_before}
 assert source.read_bytes()==raw
 report={'schema':'hepta.runtime.host-config-projection-original.v1','status':'PASS','authority':{'path':str(source),**pin(raw)},'complete_declarations':records,'observer':pin(observer.encode()),'binary':{'path':str(binary),**pin(binary.read_bytes())},'complete_cargo_inputs':cargo_before,'command':cmd,'exit_code':run.returncode,'elapsed_seconds':time.monotonic()-start,'current_native_jobs_validation_claimed':False,'runtime_rust_required':False}
 (a.output/'result.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'status':'PASS','binary':str(binary),'binary_sha256':report['binary']['sha256'],'original_declarations':len(records)}),flush=True)
if __name__=='__main__':main()
