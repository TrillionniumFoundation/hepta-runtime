// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Qualification-only exact original serde Header/Input declarations.
use std::io::{Read, Write};
mod original {
use serde::{Serialize, Deserialize};
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
	path: String,
	max_file_bytes: u64,
	max_entries: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Header {
	input: Input,
	sha256: String,
	bytes: u64,
}

const MAX_BYTES:u64=536_870_912;
pub(super) fn inspect(raw:&[u8])->serde_json::Value{
 if raw.is_empty() || raw.len()>65536{return serde_json::json!({"status":"length"});}
 let header:Header=match serde_json::from_slice(raw){Ok(h)=>h,Err(e)=>return serde_json::json!({"status":"json","diagnostic":e.to_string()})};
 if header.bytes > MAX_BYTES
  || header.bytes > header.input.max_file_bytes
  || !(64..=MAX_BYTES).contains(&header.input.max_file_bytes)
  || !(1..=256).contains(&header.input.max_entries)
 {return serde_json::json!({"status":"bound"});}
 let mut wire=Vec::from(&b"HREELFO1"[..]);
 for x in [1,0,header.input.max_file_bytes,u64::from(header.input.max_entries),header.bytes,header.input.path.len()as u64,header.sha256.len()as u64,header.bytes]{wire.extend_from_slice(&x.to_le_bytes());}
 wire.extend_from_slice(header.input.path.as_bytes());wire.extend_from_slice(header.sha256.as_bytes());
 let mut hex=String::with_capacity(wire.len()*2);for b in wire{use std::fmt::Write;write!(hex,"{b:02x}").unwrap();}
 serde_json::json!({"status":"ok","prefix_hex":hex})
}
}
fn main()->std::io::Result<()>{
 let mut input=std::io::stdin().lock();let mut output=std::io::stdout().lock();
 loop{
  let mut word=[0u8;8];let mut done=0;
  while done<8{let n=input.read(&mut word[done..])?;if n==0{if done==0{return Ok(());}return Err(std::io::ErrorKind::UnexpectedEof.into());}done+=n;}
  let size=u64::from_le_bytes(word);assert!(size<=1_048_576);let mut raw=vec![0;size as usize];input.read_exact(&mut raw)?;
  let reply=serde_json::to_vec(&original::inspect(&raw)).unwrap();output.write_all(&(reply.len()as u64).to_le_bytes())?;output.write_all(&reply)?;output.flush()?;
 }
}
