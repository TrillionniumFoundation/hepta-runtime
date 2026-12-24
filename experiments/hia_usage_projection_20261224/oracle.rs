use anyhow::{Result,bail,anyhow};
use serde_json::{Value,json};
use std::collections::BTreeMap;
use std::io::{self,BufRead};
const MAX_PAGE_BYTES:usize=65536;
fn valid_tool(value: &str) -> bool {
	!value.is_empty()
		&& value.len() <= 64
		&& value
			.bytes()
			.all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

fn wire_size(value: &Value) -> Result<usize> {
	let text = serde_json::to_string(value)?;
	let result = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
	Ok(serde_json::to_vec(&result)?.len())
}
fn usage_projection_value(
	values: [u64; 3],
	active: u64,
	tools: BTreeMap<String, u64>,
	first: Option<u128>,
	last: Option<u128>,
) -> Result<Value> {
	let unknown = values[0]
		.checked_sub(active)
		.ok_or_else(|| anyhow!("archive active count changed"))?;
	// Keep the public JSON numeric domain explicit. Original archive timestamps
	// are u128 and may exceed serde_json::Value's finite u64 domain. A
	// malformed/nonrepresentable projection must not panic or wrap.
	let total_requests = values
		.iter()
		.try_fold(0u64, |sum, value| sum.checked_add(*value))
		.ok_or_else(|| anyhow!("archive usage total count overflow"))?;
	let first = first
		.map(u64::try_from)
		.transpose()
		.map_err(|_| anyhow!("archive accepted time out of wire range"))?;
	let last = last
		.map(u64::try_from)
		.transpose()
		.map_err(|_| anyhow!("archive accepted time out of wire range"))?;
	let value = json!({"schema":"hepta-private-usage-v1","total_requests":total_requests,"completed":values[1],"failed":values[2],"unknown":unknown,"active":active,"tool_counts":tools,"first_accepted_unix_ms":first,"last_accepted_unix_ms":last,"retention":"archive_metadata_not_evicted_with_hot_cache","coverage":"metadata_retained_at_archive_introduction_and_subsequent_admitted_requests","semantics":"dispatch_observation_not_transport_delivery_or_business_success","contains_parameters_or_output":false,"scope":"same_verified_credential_or_native_session"});
	Ok(value)
}

fn tools(n:usize,len:usize)->BTreeMap<String,u64>{
 let mut r=BTreeMap::new();
 for i in 0..n{
  let mut k=String::new();k.push(if i%7==0{'_'}else{'a'});
  for x in [i/676%26,i/26%26,i%26]{k.push((b'a'+x as u8)as char);}
  while k.len()<len{k.push('z');}
  assert!(valid_tool(&k));
  r.insert(k,(i as u64).wrapping_mul(0xabcdef0123456789));
 }
 r
}
fn main(){
 for line in io::stdin().lock().lines(){
  let s=line.unwrap();let v:Vec<&str>=s.split_whitespace().collect();
  let values=[v[0].parse().unwrap(),v[1].parse().unwrap(),v[2].parse().unwrap()];
  let active=v[3].parse().unwrap();let first=v[4].parse().ok();let last=v[5].parse().ok();
  let n=v[6].parse().unwrap();let len=v[7].parse().unwrap();
  let observed=usage_projection_value(values,active,tools(n,len),first,last).and_then(|value|{
   let wire=wire_size(&value)?;
   if wire>MAX_PAGE_BYTES{bail!("usage statistics wire budget exceeded");}
   Ok((serde_json::to_string(&value)?,wire))
  });
  match observed{Ok((p,w))=>println!("{}\t{}",p,w),Err(e)=>println!("ERR:{}",e)}
 }
}
