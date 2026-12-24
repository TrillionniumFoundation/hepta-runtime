from pathlib import Path
import subprocess,hashlib
D=Path(__file__).resolve().parent
root=D.parent/'runtime-multi-export-576-20261224'
p=root/'src/mcp/runtime/operation_async.rs'
s=p.read_text()
assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()=='2d84281bc9b7a2502088af9a1cb6c424b96a69c3'
def cut(a,b):return s[s.index(a):s.index(b,s.index(a))]
o=r'''use anyhow::{Result,bail};
use std::io::{self,BufRead};
use serde_json::{Value,json};
use rmcp::model::CallToolResult;
use sha2::{Sha256,Digest};
struct Params{offset:Option<u32>,limit:Option<u16>}
struct Binding{request_id:String}
'''+cut('fn valid_id(s:','fn valid_key(')+cut('fn digest(bytes:','fn next_id(')+cut('fn base64(data:','fn phase(')+'''
fn projection(p:Params,bytes:&[u8],b:Binding,kind:&str) -> Result<String> {
 assert!(valid_id(&b.request_id));
'''+cut('\tlet limit = p.limit.unwrap_or(16384) as usize;','\tlet b = owned_binding(owner, &crypto, &p.operation_id).await?;')+cut('\tlet offset = p.offset.unwrap_or(0) as usize;','\npub(crate) fn freeze_admission()')+'''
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
     println!("{}\\t{}",p,serde_json::to_vec(&wire).unwrap().len());}
   Err(e)=>println!("ERR:{}",e)
  }
 }
}
'''
(D/'oracle.rs').write_text(o)
print(hashlib.sha256(s.encode()).hexdigest())
