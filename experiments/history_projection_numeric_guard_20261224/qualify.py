from pathlib import Path
import subprocess,json,hashlib,re
D=Path(__file__).resolve().parent;R=D.parent
base=R/'runtime-slot-copyguard-cf779'
P='src/mcp/runtime/request_audit.rs';T='src/mcp/runtime/request_audit_tests.rs'
orig=(base/P).read_text();new=(D/P).read_text();tests=(D/T).read_text()
# These exact original blobs are unchanged between #598 and #599.
assert subprocess.check_output(['git','-C',str(base),'rev-parse','HEAD'],text=True).strip()=='67a406d008a331fa2981ed4a8bf5a75ee478a207'
def cut(s,a,b):return s[s.index(a):s.index(b,s.index(a))]
oldpage=cut(orig,'fn archive_page_output(','\npub async fn archive_history(').replace('fn archive_page_output(','fn original_archive_page_output(',1)
newpage=cut(new,'fn archive_page_output(','\npub async fn archive_history(')
row=cut(new,'fn metadata_page_row(','\n#[cfg(unix)]\nfn archive_page_output(')
wire=cut(orig,'fn wire_size(value:','\n#[cfg(unix)]\nfn history_at')
deadline=cut(orig,'#[cfg(unix)]\n#[derive(Debug)]\nstruct MetadataQueryDeadline;','\n#[cfg(unix)]\nfn metadata_query_public_error(')
maxpage=re.search(r'const MAX_PAGE_BYTES: usize = ([^;]+);',orig).group(1)
# Reuse exact original row expression after state readiness; no original owner is simulated.
expr=re.search(r'page.push\(json!\((\{"request_id":record.request_id,.*?\})\)\);',orig).group(1)
head='''use anyhow::{Result,anyhow,bail};
use serde_json::{Value,json};
use std::time::Instant;
#[derive(Clone,Copy,PartialEq,Eq)] enum DurableState {Unknown,Completed,Failed}
#[derive(Clone)] struct Record {request_id:String,owner:String,tool_name:String,state:DurableState,accepted_unix_ms:u128,elapsed_ms:Option<u64>}
// Archive-page fixtures are only completed/failed. An accidental owner lookup
// is a fixture error rather than a simulated successful owner.
fn is_dispatch_active(_: &str)->Result<bool>{panic!("not a tested live-owner path")}
'''
oldrow='fn original_history_row(record:&Record,state:&str)->Value{json!('+expr+')}'
body=head+'const MAX_PAGE_BYTES:usize='+maxpage+';\n'+deadline+wire+oldrow+row+oldpage+newpage
harness=r'''
fn rec(i:u64,time:u128,state:DurableState)->Record{Record{request_id:format!("{i:064x}"),owner:"a".repeat(64),tool_name:if i%2==0{"host_list".into()}else{"file_info".into()},state,accepted_unix_ms:time,elapsed_ms:if i%3==0{None}else{Some(i)}}}
fn deadline()->Instant{Instant::now()+std::time::Duration::from_secs(10)}
fn main(){
 std::panic::set_hook(Box::new(|_|{}));
 let mut rows=0;
 for i in 0..1024u64 {
  for state in ["accepted","unknown","completed","failed"]{
   let record=rec(i,if i%2==0{i as u128}else{u64::MAX as u128},DurableState::Completed);
   let a=original_history_row(&record,state);let b=metadata_page_row(&record,state).unwrap();
   assert_eq!(serde_json::to_vec(&a).unwrap(),serde_json::to_vec(&b).unwrap());
   rows+=1;
  }
 }
 let mut pages=0;
 for size in 0..34u64 {
  let records=(0..size).map(|i|rec(i,if i%2==0{i as u128}else{u64::MAX as u128},if i%2==0{DurableState::Completed}else{DurableState::Failed})).collect::<Vec<_>>();
  for limit in (1..=32).step_by(3){
   let orig=original_archive_page_output(records.clone(),size,limit,deadline()).unwrap();
   let new=archive_page_output(records.clone(),size,limit,deadline()).unwrap();
   assert_eq!(orig,new);
   pages+=1;
  }
 }
 for timestamp in [u64::MAX as u128+1,u128::MAX] {
  let valid=rec(0,10,DurableState::Completed);let bad=rec(1,timestamp,DurableState::Failed);
  assert!(std::panic::catch_unwind(||original_history_row(&bad,"failed")).is_err());
  assert_eq!(metadata_page_row(&bad,"failed").unwrap_err().to_string(),"archive accepted time out of wire range");
  let full=vec![valid.clone(),bad.clone()];
  assert!(std::panic::catch_unwind(||original_archive_page_output(full.clone(),2,2,deadline())).is_err());
  assert_eq!(archive_page_output(full.clone(),2,2,deadline()).unwrap_err().to_string(),"archive accepted time out of wire range");
  // The original page only consumes its first requested row, preserving the
  // same continuation behavior when an unrepresentable row is beyond limit.
  assert_eq!(original_archive_page_output(full.clone(),2,1,deadline()).unwrap(),archive_page_output(full,2,1,deadline()).unwrap());
 }
 println!("{{\"valid_exact_history_rows\":{rows},\"valid_exact_archive_pages\":{pages},\"original_panics\":4,\"candidate_explicit_errors\":4,\"extra_unconsumed_rows_preserve_page\":2}}");
}
'''
(D/'extracted.rs').write_text(body+harness)
test_body=tests[tests.index('#[test]\nfn metadata_history_and_archive_reject_unrepresentable_timestamp_without_panic()'):]
(D/'extracted_test.rs').write_text(body+test_body)
tool=R/'hia-rust-toolchain-isolated/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc'
dep=R/'hia-rust-toolchain-isolated/target-runtime-576/debug/deps'
common=[str(tool),'--edition=2021','-L',f'dependency={dep}','--extern',f'anyhow={dep}/libanyhow-38211d515087f84c.rlib','--extern',f'serde_json={dep}/libserde_json-8849f628d43092a6.rlib','--extern',f'rmcp={dep}/librmcp-acd1a0f75066daed.rlib','-C','debuginfo=0','-A','dead_code']
results={}
for mode,opts in [('checked',['-C','overflow-checks=yes']),('release',['-C','opt-level=2','-C','overflow-checks=no'])]:
 bin=D/('extracted-'+mode);subprocess.run(common+opts+[str(D/'extracted.rs'),'-o',str(bin)],check=True)
 results[mode]=json.loads(subprocess.check_output([str(bin)],text=True));print(mode,results[mode])
b=D/'extracted-test';subprocess.run(common+['--test',str(D/'extracted_test.rs'),'-o',str(b)],check=True)
test_output=subprocess.check_output([str(b)],text=True);print(test_output);assert '1 passed; 0 failed' in test_output
sha=lambda b:hashlib.sha256(b).hexdigest()
(D/'summary.json').write_text(json.dumps({'base':'69c9f155f5ef09e4a5d72f605a9bd244bff394ab','source_baseline':'67a406d008a331fa2981ed4a8bf5a75ee478a207','scope':'exact original and patched pure row/archive serialization with original SDK wire budget, no original owner/DB/installed route','original_source_sha256':sha(orig.encode()),'candidate_source_sha256':sha(new.encode()),'candidate_test_sha256':sha(tests.encode()),'results':results,'extracted_candidate_unit_test':'1 pass'},indent=2)+'\n')
