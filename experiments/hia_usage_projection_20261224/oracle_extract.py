from pathlib import Path
from hashlib import sha256
D=Path(__file__).resolve().parent;R=D.parent
candidate=R/'runtime-usage-projection-591-lab/src/mcp/runtime/request_archive_index.rs'
original=R/'runtime-slot-copyguard-cf779/src/mcp/runtime/request_audit.rs'
s=candidate.read_text();w=original.read_text()
assert sha256(s.encode()).hexdigest()=='221f5ca621888c0e3f846f028933ee2fce36d40767ebdb6301d55982fad1cb1d'
def cut(s,a,b):return s[s.index(a):s.index(b,s.index(a))]
o=r'''use anyhow::{Result,bail,anyhow};
use serde_json::{Value,json};
use std::collections::BTreeMap;
use std::io::{self,BufRead};
const MAX_PAGE_BYTES:usize=65536;
'''+cut(w,'fn valid_tool(value:','fn new_id(')+cut(w,'fn wire_size(value:','\n#[cfg(unix)]\nfn history_at')+cut(s,'fn usage_projection_value(','\n#[cfg(test)]\n#[path')+r'''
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
'''
(D/'oracle.rs').write_text(o)
