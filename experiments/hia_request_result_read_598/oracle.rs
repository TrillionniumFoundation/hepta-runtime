use anyhow::{anyhow,bail,Result};
use std::io::{self,BufRead};
use serde_json::{Value,json};
use rmcp::model::CallToolResult;
use sha2::{Sha256,Digest};
struct Params{request_id:String,offset:Option<u32>,limit:Option<u16>}
#[derive(PartialEq,Eq)] enum ResultState{Unknown,Stored,Overflow,RefusedDto,NotCompleted}
struct Record{state:ResultState,payload_base64:Option<String>,payload_bytes:Option<usize>,payload_sha256:Option<String>}
const MAX_RESULT_BYTES: usize = 64 * 1024;
const MAX_PAGE_BYTES: usize = 64 * 1024;
fn digest(data: &[u8]) -> String {
	Sha256::digest(data)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
fn base64(data: &[u8]) -> String {
	const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
	for row in data.chunks(3) {
		let n = ((row[0] as u32) << 16)
			| ((row.get(1).copied().unwrap_or(0) as u32) << 8)
			| row.get(2).copied().unwrap_or(0) as u32;
		out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
		out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
		out.push(if row.len() > 1 {
			ALPHABET[((n >> 6) & 63) as usize] as char
		} else {
			'='
		});
		out.push(if row.len() > 2 {
			ALPHABET[(n & 63) as usize] as char
		} else {
			'='
		});
	}
	out
}
fn unbase64(text: &str) -> Result<Vec<u8>> {
	if text.len() > MAX_RESULT_BYTES.div_ceil(3) * 4 || !text.len().is_multiple_of(4) {
		bail!("retained bytes refused");
	}
	fn value(b: u8) -> Option<u32> {
		match b {
			b'A'..=b'Z' => Some((b - b'A') as u32),
			b'a'..=b'z' => Some((b - b'a' + 26) as u32),
			b'0'..=b'9' => Some((b - b'0' + 52) as u32),
			b'+' => Some(62),
			b'/' => Some(63),
			_ => None,
		}
	}
	let mut output = Vec::new();
	for row in text.as_bytes().as_chunks::<4>().0 {
		let a = value(row[0]).ok_or_else(|| anyhow!("retained bytes refused"))?;
		let b = value(row[1]).ok_or_else(|| anyhow!("retained bytes refused"))?;
		let c = if row[2] == b'=' {
			0
		} else {
			value(row[2]).ok_or_else(|| anyhow!("retained bytes refused"))?
		};
		let d = if row[3] == b'=' {
			0
		} else {
			value(row[3]).ok_or_else(|| anyhow!("retained bytes refused"))?
		};
		let n = (a << 18) | (b << 12) | (c << 6) | d;
		output.push((n >> 16) as u8);
		if row[2] != b'=' {
			output.push((n >> 8) as u8);
		}
		if row[3] != b'=' {
			output.push(n as u8);
		}
	}
	if output.len() > MAX_RESULT_BYTES || base64(&output) != text {
		bail!("retained bytes refused");
	}
	Ok(output)
}
fn page(value: Value) -> Result<String> {
	let text = serde_json::to_string(&value)?;
	let wire = CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	if serde_json::to_vec(&wire)?.len() > MAX_PAGE_BYTES {
		bail!("request receipt page exceeds wire limit");
	}
	Ok(text)
}

fn read_result(params:Params,record:Option<Record>) -> Result<String> {
	let limit = params.limit.unwrap_or(16384) as usize;
	if !(1..=16384).contains(&limit) {
		bail!("request result page limit must be 1..16384");
	}

    // The original owner/audit/config/policy-bound lookup is the fixture
    // dependency boundary. This oracle never constructs or authenticates it.
    let record=record.ok_or_else(|| anyhow!("original result was not retained; never replay automatically"))?;
	if record.state != ResultState::Stored {
		bail!("original result unavailable in retained state; never replay automatically");
	}
	let bytes = unbase64(
		record
			.payload_base64
			.as_deref()
			.ok_or_else(|| anyhow!("retained result refused"))?,
	)?;
	if record.payload_bytes != Some(bytes.len())
		|| record.payload_sha256.as_deref() != Some(digest(&bytes).as_str())
	{
		bail!("retained result integrity refused");
	}
	let offset = params.offset.unwrap_or(0) as usize;
	if offset > bytes.len() {
		bail!("request result offset exceeds retained length");
	}
	let end = offset.saturating_add(limit).min(bytes.len());
	page(
		json!({"request_id":params.request_id,"offset":offset,"next_offset":end,"total_bytes":bytes.len(),
		"eof":end==bytes.len(),"data_base64":base64(&bytes[offset..end]),"result_sha256":record.payload_sha256,
		"format":"serialized_native_CallToolResult_with_request_identity_before_retention_ack_and_transport_normalization",
		"immutable_snapshot":true,"automatic_retry":false,"delivery_proven":false}),
	)
}

fn main(){
 for row in io::stdin().lock().lines(){
  let v:Value=serde_json::from_str(&row.unwrap()).unwrap();
  if v["mode"]=="decode" {
   match unbase64(v["wire"].as_str().unwrap()){
    Ok(bytes)=>println!("{}",json!({"decoded":base64(&bytes)})),Err(e)=>println!("{}",json!({"error":e.to_string()}))}
   continue;
  }
  let params=Params{request_id:v["request_id"].as_str().unwrap().to_owned(),offset:v["offset"].as_u64().map(|n|n.try_into().unwrap()),limit:v["limit"].as_u64().map(|n|n.try_into().unwrap())};
  let record=if v["record"].is_null(){None}else{let r=&v["record"]; Some(Record{
   state:match r["state"].as_str().unwrap(){"stored"=>ResultState::Stored,"unknown"=>ResultState::Unknown,"overflow"=>ResultState::Overflow,"not_retained_dto"=>ResultState::RefusedDto,"not_completed"=>ResultState::NotCompleted,_=>panic!("test state")},
   payload_base64:r["wire"].as_str().map(str::to_owned),payload_bytes:r["length"].as_u64().map(|n|n.try_into().unwrap()),payload_sha256:r["sha256"].as_str().map(str::to_owned)})};
  match read_result(params,record){
   Ok(text)=>{let wire=CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);println!("{}",json!({"text":text,"wire_length":serde_json::to_vec(&wire).unwrap().len()}));}
   Err(e)=>println!("{}",json!({"error":e.to_string()}))
  }
 }
}
