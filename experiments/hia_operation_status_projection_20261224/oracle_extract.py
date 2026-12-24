from pathlib import Path
from hashlib import sha256
import subprocess
D=Path(__file__).resolve().parent
root=D.parent/'runtime-multi-export-576-20261224'
p=root/'src/mcp/runtime/operation_async.rs'
s=p.read_text()
assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()=='2d84281bc9b7a2502088af9a1cb6c424b96a69c3'
def cut(a,b):return s[s.index(a):s.index(b,s.index(a))]
obs=cut('\tlet state = if live != "unknown"','\npub(crate) async fn cancel(')
obs=obs.replace('Ok(Some(\n\t\tjson!','let observed = json!').replace('}),\n\t))','});')
assert 'Ok(Some' not in obs
insert=cut('\tlet mut object = observed','\npub(crate) async fn result(')
o='''use anyhow::{Result,bail,anyhow};
use serde_json::{Value,json};
use rmcp::model::CallToolResult;
use std::io::{self,BufRead};
const MAX_PAYLOAD_BYTES:usize=1048576;
struct Binding{request_id:String,tool_name:String}
'''+cut('pub(super) fn eligible','impl ReadOperation').replace('pub(super) fn','fn')+cut('fn valid_id','fn valid_key')+cut('fn page(value','fn phase(')+'''
fn projection(b: Binding, live:&str, durable:Option<String>, audit_metadata_available:bool, payload:Option<()>) -> Result<String> {
    assert!(eligible(&b.tool_name)&&valid_id(&b.request_id));
'''+obs.strip().removesuffix('}')+'\n'+insert+'''
fn main() {
 for r in io::stdin().lock().lines() {
  let line=r.unwrap(); let v:Vec<&str>=line.split_whitespace().collect();
  let b=Binding{request_id:v[4].into(),tool_name:v[5].into()};
  let durable=if v[1]=="NONE"{None}else{Some(v[1].into())};
  let p=projection(b,v[0],durable,v[2]=="1",if v[3]=="1"{Some(())}else{None}).unwrap();
  let wire=CallToolResult::success(vec![rmcp::model::ContentBlock::text(&p)]);
  println!("{}\\t{}",p,serde_json::to_vec(&wire).unwrap().len());
 }
}
'''
(D/'oracle.rs').write_text(o)
print('source',sha256(s.encode()).hexdigest())
