from pathlib import Path
from hashlib import sha256
D=Path(__file__).resolve().parent;R=D.parent
s=(R/'runtime-history-projection-591-lab/src/mcp/runtime/request_audit.rs').read_text()
assert sha256(s.encode()).hexdigest()=='cd5a7f8a765818f01f4d6d9daa14679dfefdff075d1380950fa563de112d07c5'
def cut(a,b):return s[s.index(a):s.index(b,s.index(a))]
row=cut('fn metadata_page_row(','\n#[cfg(unix)]\nfn archive_page_output(')
wire=cut('fn wire_size(value:','\n#[cfg(unix)]\nfn history_at')
arc=cut('\tlet output = json!({"requests":page,"next_after_id":next,"total":total,','\n\tlet serialized = serde_json::to_string(&output)?;')
hist=cut('\tlet output = json!({"requests":page,"next_after_id":next,"retention":','\n\tOk(serde_json::to_string(&output)?)')
o=r'''use anyhow::{Result,bail,anyhow};
use serde_json::{Value,json};
use std::io::{self,BufRead};
const MAX_GLOBAL:usize=512;const MAX_OWNER:usize=128;const MAX_PAGE_BYTES:usize=65536;
#[derive(Clone)] struct Record{ request_id:String,tool_name:String,accepted_unix_ms:u128,elapsed_ms:Option<u64> }
'''+row+wire+r'''
fn projection(mode:usize,records:Vec<(Record,&str)>,more:bool,total:u64)->Result<(String,usize)>{
 let mut page=Vec::new();
 for (record,state) in records{page.push(metadata_page_row(&record,state)?);}
 let next=if more{page.last().map(|row|row["request_id"].clone())}else{None};
 if mode==1{
'''+arc+r'''
  Ok((serde_json::to_string(&output)?,wire_size(&output)?))
 }else{
'''+hist+r'''
  Ok((serde_json::to_string(&output)?,wire_size(&output)?))
 }
}
fn main(){
 let states=["unknown","accepted","completed","failed"];
 for line in io::stdin().lock().lines(){
  let line=line.unwrap();let parts:Vec<&str>=line.split_whitespace().collect();
  let mode:usize=parts[0].parse().unwrap();let n:usize=parts[1].parse().unwrap();let more:usize=parts[2].parse().unwrap();let total:u64=parts[3].parse().unwrap();
  let seed:u64=parts[4].parse().unwrap();let bad:usize=parts[5].parse().unwrap();
  let mut records=Vec::new();
  for i in 0..n{
    let id=format!("{:064x}",seed*100+(i as u64));
    let t=if (i+seed as usize)%2==0 {"host_list".into()}else{"a".repeat(64)};
    let mut time=if i%3==0{u64::MAX as u128}else{(seed*1000+i as u64)as u128};
    if bad==i{time=u64::MAX as u128+1}
    let elapsed=if i%2==0{None}else{Some(u64::MAX-(i as u64))};
    records.push((Record{request_id:id,tool_name:t,accepted_unix_ms:time,elapsed_ms:elapsed},states[(i+seed as usize)%4]));
  }
  match projection(mode,records,more==1,total){
   Ok((p,w))=>println!("{}\t{}",p,w),
   Err(e)=>println!("ERR:{}",e)
  }
 }
}
'''
(D/'oracle.rs').write_text(o)
print(len(o))
