"""Extract exact stock/patched projection and actual SDK wire-size helper, no filesystem owner operations."""
from pathlib import Path
import subprocess,hashlib,json,os
D=Path(__file__).resolve().parent; R=D.parent
BASE=R/'runtime-slot-copyguard-cf779'
assert subprocess.check_output(['git','-C',str(BASE),'rev-parse','HEAD'],text=True).strip()=='67a406d008a331fa2981ed4a8bf5a75ee478a207'
P='src/mcp/runtime/request_archive_index.rs'; T='src/mcp/runtime/request_usage_projection_tests.rs'
orig=(BASE/P).read_text();new=(D/P).read_text();tests=(D/T).read_text()
def cut(s,a,b):return s[s.index(a):s.index(b,s.index(a))]
o=orig[orig.index('\tlet unknown = values[0]\n\t\t.checked_sub(active)',orig.index('fn usage_for_owner(')):]
o=o[:o.index('\n#[cfg(test)]\n#[path')]
orig_fn='fn original(values:[u64;3],active:u64,tools:BTreeMap<String,u64>,first:Option<u128>,last:Option<u128>)->Result<Value>{\n'+o
patched_fn=cut(new,'fn usage_projection_value(','\n#[cfg(test)]\n#[path')
w=(BASE/'src/mcp/runtime/request_audit.rs').read_text()
wire=cut(w,'fn wire_size(value:','\n#[cfg(unix)]\nfn history_at')
maxpage=__import__('re').search(r'const MAX_PAGE_BYTES: usize = ([^;]+);',w).group(1)
head='''use anyhow::{Result,anyhow,bail};
use serde_json::{Value,json};
use std::collections::BTreeMap;
'''
harness=r'''
fn main(){
 std::panic::set_hook(Box::new(|_|{}));
 let mut n=0u64;let mut rng=1234567u64;
 let mut max_wire=0usize;
 for i in 0..4096{
   rng=rng.wrapping_mul(6364136223846793005).wrapping_add(1);
   let values=[rng&0xffff,(rng>>16)&0xffff,(rng>>32)&0xffff];
   let active=if values[0]>0 {rng% (values[0]+1)}else{0};
   let first=if i%3==0 {None}else{Some(rng as u128)};
   let last=if i%4==0 {None}else{Some(u64::MAX as u128)};
   let tools=BTreeMap::from([("host_list".into(),values[0]),("file_info".into(),values[1])]);
   let a=original(values,active,tools.clone(),first,last).unwrap();
   let b=usage_projection_value(values,active,tools,first,last).unwrap();
   assert_eq!(serde_json::to_vec(&a).unwrap(),serde_json::to_vec(&b).unwrap());
   assert_eq!(wire_size(&a).unwrap(),wire_size(&b).unwrap());
   max_wire=max_wire.max(wire_size(&b).unwrap());n+=1;
 }
 for vs in [[u64::MAX,0,0],[0,u64::MAX,0],[0,0,u64::MAX],[u64::MAX-2,1,1]]{
  let a=original(vs,0,BTreeMap::new(),Some(0),Some(u64::MAX as u128)).unwrap();
  let b=usage_projection_value(vs,0,BTreeMap::new(),Some(0),Some(u64::MAX as u128)).unwrap();
  assert_eq!(a,b);n+=1;
 }
 let mut panic_count=0;let mut wrapped=0;let mut explicit=0;
 let bad=[
  ([0,0,0],1,None,None),
  ([u64::MAX,1,0],0,None,None),
  ([0,u64::MAX,1],0,None,None),
  ([1,0,0],0,Some(u64::MAX as u128+1),None),
  ([1,0,0],0,None,Some(u128::MAX)),
 ];
 for (vs,active,first,last) in bad{
  match std::panic::catch_unwind(||original(vs,active,BTreeMap::new(),first,last)){
   Err(_)=>panic_count+=1,Ok(Ok(_))=>wrapped+=1,Ok(Err(_))=>explicit+=1
  }
  assert!(std::panic::catch_unwind(||usage_projection_value(vs,active,BTreeMap::new(),first,last)).unwrap().is_err());
 }
 println!("{{\"valid_exact_rows\":{n},\"original_panics\":{panic_count},\"original_wrapped_results\":{wrapped},\"original_explicit_errors\":{explicit},\"candidate_explicit_errors\":5,\"max_valid_wire_bytes\":{max_wire}}}");
}
'''
f=head+'const MAX_PAGE_BYTES:usize='+maxpage+';\n'+wire+'\n'+orig_fn+'\n'+patched_fn+'\n'+harness
(D/'extracted.rs').write_text(f)
test_body=tests[tests.index('#[test]\nfn usage_projection_checked_arithmetic_and_wire_timestamp_domain()'):]
(D/'extracted_test.rs').write_text(head+patched_fn+'\n'+test_body)
tool=R/'hia-rust-toolchain-isolated/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc'
dep=R/'hia-rust-toolchain-isolated/target-runtime-576/debug/deps'
common=[str(tool),'--edition=2021','-L',f'dependency={dep}','--extern',f'anyhow={dep}/libanyhow-38211d515087f84c.rlib','--extern',f'serde_json={dep}/libserde_json-8849f628d43092a6.rlib','--extern',f'rmcp={dep}/librmcp-acd1a0f75066daed.rlib','-C','debuginfo=0']
results={}
for mode,opts in [('checked',['-C','overflow-checks=yes']),('release',['-C','opt-level=2','-C','overflow-checks=no'])]:
 bin=D/('extracted-'+mode);subprocess.run(common+opts+[str(D/'extracted.rs'),'-o',str(bin)],check=True)
 results[mode]=json.loads(subprocess.check_output([str(bin)],text=True))
 print(mode,results[mode])
b=D/'extracted-test';subprocess.run(common+['--test',str(D/'extracted_test.rs'),'-o',str(b)],check=True)
test_output=subprocess.check_output([str(b)],text=True);print(test_output)
assert '1 passed; 0 failed' in test_output
sha=lambda b:hashlib.sha256(b).hexdigest()
(D/'summary.json').write_text(json.dumps({'base':'67a406d008a331fa2981ed4a8bf5a75ee478a207','scope':'exact extracted original and candidate functions and added test; no actual DB, full crate or deployed service qualification','original_source_sha256':sha(orig.encode()),'candidate_source_sha256':sha(new.encode()),'candidate_test_sha256':sha(tests.encode()),'rustc':subprocess.check_output([str(tool),'--version'],text=True).strip(),'results':results,'extracted_candidate_unit_test':'1 pass'},indent=2)+'\n')
