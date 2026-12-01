# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed original redb checksum and Archive Entry component reference.

This extracts whole original data functions and types. The transaction-dependent
migration functions and tests remain outside this explicitly named data profile.
"""
from pathlib import Path
import argparse,hashlib,json
SHA=lambda v:hashlib.sha256(v).hexdigest()
PINS={
 "src/mcp/runtime/request_audit.rs":"b5189f2923153ffa83d0b45a7cdf89873b0f17ebbe6ec1b174c05bab291d73da",
 "src/mcp/runtime/request_archive_codec.rs":"8201e82a69debf0243f9145f2b6fac8dfac5ec417cbe4f3f14b35f1a8c3a6e94",
 "src/mcp/runtime/request_archive_codec_tests.rs":"7abd426b562fc6a7dcffa5003b309767dcbfecdeb691bd60e8105e3dfde65976",
 "src/mcp/runtime/request_archive_index.rs":"1e9b09402344924e77d55d8b989c63315719b32dc076476bb0232724f9481859",
 "src/mcp/runtime/request_archive_cold.rs":"61233e6c810265350de845ca2e5e07359918fbd5c0359433dec3618d39f81a16",
}
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True);p.add_argument("--redb-source",type=Path,required=True);p.add_argument("--fullgraph-cas",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 inputs={n:(a.source/n).read_bytes()for n in PINS}
 for n,h in PINS.items():assert SHA(inputs[n])==h,n
 hash_source=a.redb_source/"src/tree_store/page_store/xxh3.rs";xxh=hash_source.read_bytes();assert len(xxh)==27630 and SHA(xxh)=="70090eb9b698cae809c63f1c938e81f97115d0494489ebdba92af4566c774844"
 manifest_raw=(a.fullgraph_cas/"complete-manifest.json").read_bytes();assert SHA(manifest_raw)=="847d37664092538e721fecc87ed9b3a066c466ccabc1d21668f9c5c359aaebef"
 manifest=json.loads(manifest_raw)
 def get(name):
  row=manifest["entries"][name];assert row["kind"]=="file"
  v=b"".join((a.fullgraph_cas/"objects"/k).read_bytes()for k,_ in row["chunks"]);assert len(v)==row["bytes"]and SHA(v)==row["sha256"]
  return v
 lock=get("original-project/Cargo.lock");assert SHA(lock)=="b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823"
 artifact_raw=get("watch-attempt-v5/compiler-artifacts.json");artifacts=json.loads(artifact_raw)
 (a.output/"dependencies").mkdir();picked=[];externs={}
 wanted={"serde","serde_core","serde_json","serde_derive","anyhow","itoa","memchr","zmij"}
 for name in sorted(wanted):
  rows=[r for r in artifacts if r.get("reason")=="compiler-artifact"and r["target"]["name"]==name and r["target"]["kind"]==(["proc-macro"]if name=="serde_derive"else["lib"])and r["profile"]["opt_level"]==("0"if name=="serde_derive"else"3")]
  if name=="serde_json":rows=[r for r in rows if r["features"]==["alloc","default","float_roundtrip","raw_value","std"]]
  assert len(rows)==1,(name,len(rows));r=rows[0];picked.append(r)
  filenames=[n for n in r["filenames"]if n.endswith(".rlib")or n.endswith(".so")];assert len(filenames)==1
  path=Path(filenames[0]);logical="full-original-target/release/deps/"+path.name;v=get(logical);(a.output/"dependencies"/path.name).write_bytes(v)
  if name in("serde","serde_json","anyhow"):externs[name]="dependencies/"+path.name
 (a.output/"Cargo.lock.original").write_bytes(lock);(a.output/"compiler-artifacts.original.json").write_bytes(artifact_raw)
 audit=inputs["src/mcp/runtime/request_audit.rs"].decode();idx=inputs["src/mcp/runtime/request_archive_index.rs"].decode();cold=inputs["src/mcp/runtime/request_archive_cold.rs"].decode();codec=inputs["src/mcp/runtime/request_archive_codec.rs"].decode();tests=inputs["src/mcp/runtime/request_archive_codec_tests.rs"].decode()
 def function(text,name):
  start=text.index("fn "+name+"(");start=text.rfind("\n",0,start)+1;end=text.index("\n}",start)+2;return text[start:end]
 enum=audit[audit.index("#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]"):audit.index("\nmod record_schema")]
 record=audit[audit.index("mod record_schema {"):audit.index("\n/// The private owner")]
 types=idx[idx.index("#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]"):idx.index("\n// This is only a per-slot")]
 body=codec[codec.index("use super::*;"):codec.index("pub(super) fn mark_new")]
 test_body=tests[:tests.index("fn fixture()")]
 segments=[("state","src/mcp/runtime/request_audit.rs",enum),("record","src/mcp/runtime/request_audit.rs",record),("types","src/mcp/runtime/request_archive_index.rs",types),("id","src/mcp/runtime/request_archive_index.rs",function(idx,"id")),("valid_tool","src/mcp/runtime/request_audit.rs",function(audit,"valid_tool")),("stamp_value","src/mcp/runtime/request_archive_cold.rs",function(cold,"stamp_value")),("decode_stamp","src/mcp/runtime/request_archive_cold.rs",function(cold,"decode_stamp")),("codec_data","src/mcp/runtime/request_archive_codec.rs",body),("two_original_methods","src/mcp/runtime/request_archive_codec_tests.rs",test_body)]
 rust=RUST
 for name,_,value in segments:rust=rust.replace("@@"+name.upper()+"@@",value)
 assert "@@"not in rust
 blocks=[]
 for name,n,value in segments:
  raw=value.encode();assert inputs[n].count(raw)==1 and rust.encode().count(raw)==1
  blocks.append(dict(name=name,path=n,source_offset=inputs[n].index(raw),bytes=len(raw),sha256=SHA(raw),target_offset=rust.encode().index(raw)))
 (a.output/"oracle.rs").write_text(rust);(a.output/"original-xxh3.rs").write_bytes(xxh)
 (a.output/"originals").mkdir()
 for n,v in inputs.items():(a.output/"originals"/Path(n).name).write_bytes(v)
 result=dict(schema="hepta.runtime.redb-original-data-reference.v1",scope="Exact complete data functions; original fullgraph dependency artifacts. No database transaction/migration/public qualification.",original_source={n:dict(bytes=len(v),sha256=SHA(v))for n,v in inputs.items()},blocks=blocks,xxh3=dict(bytes=len(xxh),sha256=SHA(xxh)),fullgraph_manifest_sha256=SHA(manifest_raw),compiler_artifacts_sha256=SHA(artifact_raw),lock_sha256=SHA(lock),actual_dependencies=picked,externs=externs,oracle_sha256=SHA(rust.encode()),included_original_codec_methods=2,excluded_original_transaction_methods=2,original_test_bodies_unchanged=True)
 for n,v in inputs.items():assert(a.source/n).read_bytes()==v
 assert hash_source.read_bytes()==xxh and(a.fullgraph_cas/"complete-manifest.json").read_bytes()==manifest_raw
 (a.output/"reference.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result,sort_keys=True))
RUST=r'''#![allow(dead_code,unused_imports)]
use serde::{Deserialize,Serialize};
use anyhow::{bail,Result};
use std::io::{Read,Write};
@@STATE@@
@@RECORD@@
type Id=[u8;32];
@@TYPES@@
@@ID@@
@@VALID_TOOL@@
mod cold {
 use super::*;
 @@STAMP_VALUE@@
 @@DECODE_STAMP@@
}
mod codec {
 @@CODEC_DATA@@
 #[cfg(test)]
 mod tests {
 @@TWO_ORIGINAL_METHODS@@
 }
}
mod tree_store {pub mod page_store {pub mod xxh3 {
 include!("original-xxh3.rs");
 pub fn original_scalar(data:&[u8],seed:u64)->u128 {
  if data.len()<=240 {hash128_0to240(data,&DEFAULT_SECRET,seed)}
  else {hash128_large_generic(data,seed,gen_secret_generic,scramble_accumulators_generic,accumulate_stripe_generic)}
 }
}}}
fn word(v:&[u8],n:usize)->u64{u64::from_le_bytes(v[n..n+8].try_into().unwrap())}
fn put(v:&mut[u8],n:usize,x:u64){v[n..n+8].copy_from_slice(&x.to_le_bytes());}
fn error(code:u64)->Vec<u8>{let mut v=vec![0;32];v[..8].copy_from_slice(b"HRAACR01");put(&mut v,8,code);v}
fn stamp(v:&mut[u8],at:usize,s:FileStamp){
 for (i,x) in [s.device,s.inode,u64::from(s.mode),u64::from(s.uid),s.links,s.length,s.modified.0 as u64,s.modified.1 as u64,s.changed.0 as u64,s.changed.1 as u64].iter().enumerate(){put(v,at+i*8,*x);}
}
fn typed(e:Entry)->Vec<u8>{
 let fields=[e.record.request_id.as_bytes(),e.record.owner.as_bytes(),e.record.tool_name.as_bytes()];
 let mut v=vec![0;240+fields.iter().map(|x|x.len()).sum::<usize>()];v[..8].copy_from_slice(b"HRAACR01");
 put(&mut v,16,match e.record.state {DurableState::Unknown=>0,DurableState::Completed=>1,DurableState::Failed=>2});
 put(&mut v,24,e.record.accepted_unix_ms as u64);put(&mut v,32,(e.record.accepted_unix_ms>>64)as u64);
 put(&mut v,40,u64::from(e.record.elapsed_ms.is_some()));put(&mut v,48,e.record.elapsed_ms.unwrap_or(0));let size=v.len();put(&mut v,56,size as u64);
 stamp(&mut v,128,e.stamp);let mut at=240;
 for(i,x)in fields.iter().enumerate(){put(&mut v,64+16*i,at as u64);put(&mut v,72+16*i,x.len()as u64);v[at..at+x.len()].copy_from_slice(x);at+=x.len();}
 v
}
fn compact_error(e:anyhow::Error)->Vec<u8>{
 match e.to_string().as_str() {
  "invalid compact archive row"=>error(1),"invalid compact archive elapsed"=>error(2),"invalid compact archive state"=>error(3),
  "invalid ordered archive stamp"=>error(8),_=>error(4)
 }
}
fn run(frame:&[u8])->Vec<u8>{
 assert!(frame.len()>=32);
 if &frame[..8]==b"HRAH3Q01"{
  assert_eq!(word(frame,8),1);assert_eq!(word(frame,24)as usize,frame.len()-32);let seed=word(frame,16);
  let value=tree_store::page_store::xxh3::hash128_with_seed(&frame[32..],seed);
  assert_eq!(value,tree_store::page_store::xxh3::original_scalar(&frame[32..],seed));
  let mut v=vec![0;32];v[..8].copy_from_slice(b"HRAH3R01");v[16..].copy_from_slice(&value.to_le_bytes());return v
 }
 assert_eq!(&frame[..8],b"HRAACQ01");assert_eq!(word(frame,24),0);assert_eq!(word(frame,16)as usize,frame.len()-32);
 let op=word(frame,8);let raw=&frame[32..];
 if op==5 {return match cold::decode_stamp(raw){Ok(s)=>{let mut v=vec![0;112];v[..8].copy_from_slice(b"HRAACR01");stamp(&mut v,32,s);v},Err(_)=>error(8)}}
 if op==2 || (op==4&&raw.starts_with(b"HAR1")) {
  match codec::view(raw){Ok(_)=>return typed(codec::decode(raw).unwrap()),Err(e)=>return compact_error(e)}
 }
 let e:Entry=match serde_json::from_slice(raw){Ok(e)=>e,Err(_)=>return error(5)};
 if op==3 {
  if !valid_tool(&e.record.tool_name){return error(6)}
  match codec::encode(&e){Ok(raw)=>{let mut v=vec![0;32+raw.len()];v[..8].copy_from_slice(b"HRAACR01");put(&mut v,16,raw.len()as u64);v[32..].copy_from_slice(&raw);return v},Err(_)=>return error(7)}
 }
 assert!(op==1||op==4);typed(e)
}
fn main()->std::io::Result<()>{
 let mut input=std::io::stdin().lock();let mut output=std::io::stdout().lock();
 loop {let mut head=[0;4];match input.read_exact(&mut head){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::UnexpectedEof=>break,Err(e)=>return Err(e)}
 let size=u32::from_le_bytes(head)as usize;let mut raw=vec![0;size];input.read_exact(&mut raw)?;
 let response=run(&raw);output.write_all(&(response.len()as u32).to_le_bytes())?;output.write_all(&response)?;
 }output.flush()
}
''';
if __name__=="__main__":main()
