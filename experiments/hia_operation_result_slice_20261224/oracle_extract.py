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
struct Params{offset:Option<u32>,limit:Option<u16>}
'''+cut('fn base64(data:','fn page(value')+'''
fn slice(p:Params,bytes:&[u8]) -> Result<Vec<u8>> {
'''+cut('\tlet limit = p.limit.unwrap_or(16384) as usize;','\tlet b = owned_binding(owner, &crypto, &p.operation_id).await?;')+cut('\tlet offset = p.offset.unwrap_or(0) as usize;','\tpage(\n\t\tjson!({"operation_id":b.request_id,"offset":offset')+'''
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
'''
(D/'oracle.rs').write_text(o)
print(hashlib.sha256(s.encode()).hexdigest())
