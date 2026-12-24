use anyhow::{Result,bail};
use std::io::{self,BufRead};
use serde_json::{Value,json};
use rmcp::model::CallToolResult;
use sha2::{Sha256,Digest};
struct Params{offset:Option<u32>,limit:Option<u16>}
struct Binding{request_id:String}
fn valid_id(s: &str) -> bool {
	s.len() == 64
		&& s.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn digest(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
fn base64(data: &[u8]) -> String {
	const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
	for r in data.chunks(3) {
		let n = ((r[0] as u32) << 16)
			| ((r.get(1).copied().unwrap_or(0) as u32) << 8)
			| (r.get(2).copied().unwrap_or(0) as u32);
		out.push(A[((n >> 18) & 63) as usize] as char);
		out.push(A[((n >> 12) & 63) as usize] as char);
		out.push(if r.len() > 1 {
			A[((n >> 6) & 63) as usize] as char
		} else {
			'='
		});
		out.push(if r.len() > 2 {
			A[(n & 63) as usize] as char
		} else {
			'='
		});
	}
	out
}
fn page(value: Value) -> Result<String> {
	let text = serde_json::to_string(&value)?;
	let wire = CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	if serde_json::to_vec(&wire)?.len() > 64 * 1024 {
		bail!("operation wire budget exceeded");
	}
	Ok(text)
}

fn projection(p:Params,bytes:&[u8],b:Binding,kind:&str) -> Result<String> {
 assert!(valid_id(&b.request_id));
	let limit = p.limit.unwrap_or(16384) as usize;
	if !(1..=16384).contains(&limit) {
		bail!("operation result limit must be 1..16384");
	}
	let offset = p.offset.unwrap_or(0) as usize;
	if offset > bytes.len() {
		bail!("operation result offset exceeds retained length");
	}
	let end = offset.saturating_add(limit).min(bytes.len());
	page(
		json!({"operation_id":b.request_id,"offset":offset,"next_offset":end,"total_bytes":bytes.len(),
        "eof":end==bytes.len(),"data_base64":base64(&bytes[offset..end]),"result_sha256":digest(bytes),
        "payload_kind":kind,"format":"serialized_original_native_sdk_payload_before_operation_metadata_and_transport_normalization",
        "immutable_snapshot":true,"automatic_retry":false,"delivery_proven":false}),
	)
}
fn main(){
 for r in io::stdin().lock().lines(){
  let line=r.unwrap(); let v:Vec<&str>=line.split_whitespace().collect();
  let n=v[0].parse::<usize>().unwrap();let seed=v[1].parse::<usize>().unwrap();
  let offset=v[2].parse::<u32>().ok();let limit=v[3].parse::<u16>().ok();
  let bytes=(0..n).map(|i|((i*73+seed*17)&255) as u8).collect::<Vec<_>>();
  let b=Binding{request_id:v[4].into()};
  let kind=if v[5]=="0"{"native_result"}else{"native_error"};
  match projection(Params{offset,limit},&bytes,b,kind){
   Ok(p)=>{let wire=CallToolResult::success(vec![rmcp::model::ContentBlock::text(&p)]);
     println!("{}\t{}",p,serde_json::to_vec(&wire).unwrap().len());}
   Err(e)=>println!("ERR:{}",e)
  }
 }
}
