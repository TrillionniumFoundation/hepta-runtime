use anyhow::{Result,bail};
use std::io::{self,BufRead};
struct Params{offset:Option<u32>,limit:Option<u16>}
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

fn slice(p:Params,bytes:&[u8]) -> Result<Vec<u8>> {
	let limit = p.limit.unwrap_or(16384) as usize;
	if !(1..=16384).contains(&limit) {
		bail!("operation result limit must be 1..16384");
	}
	let offset = p.offset.unwrap_or(0) as usize;
	if offset > bytes.len() {
		bail!("operation result offset exceeds retained length");
	}
	let end = offset.saturating_add(limit).min(bytes.len());

    let mut out=Vec::new();
    for n in [offset,end,bytes.len(),(end==bytes.len()) as usize]{out.extend_from_slice(&(n as u32).to_le_bytes());}
    out.extend_from_slice(base64(&bytes[offset..end]).as_bytes());
    Ok(out)
}
fn main(){
 for r in io::stdin().lock().lines(){
  let line=r.unwrap(); let v:Vec<&str>=line.split_whitespace().collect();
  let n=v[0].parse::<usize>().unwrap();let seed=v[1].parse::<usize>().unwrap();
  let offset=v[2].parse::<u32>().ok();let limit=v[3].parse::<u16>().ok();
  let bytes=(0..n).map(|i|((i*73+seed*17)&255) as u8).collect::<Vec<_>>();
  match slice(Params{offset,limit},&bytes){
   Ok(result)=>println!("{}", result.iter().map(|b|format!("{:02x}",b)).collect::<String>()),
   Err(e)=>println!("ERR:{}",e)
  }
 }
}
