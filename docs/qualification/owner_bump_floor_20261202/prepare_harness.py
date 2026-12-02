"""Extract byte-identical pure shipping-owner functions; no runtime/kernel execution.

The synthetic outer frame is test plumbing. This does not compile the full server,
run auth/seccomp/durable storage, or independently evaluate the supplied graph.
"""
import argparse,hashlib,json,pathlib
p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('--native-root');a=p.parse_args()
root=pathlib.Path(a.root).resolve();native=pathlib.Path(a.native_root).resolve() if a.native_root else root/'crates/weight-program-native'
owner=root/'src/mcp/weight_program.rs';worker=root/'src/mcp/weight_program_worker.rs';tests=root/'src/mcp/weight_program_bump_floor_tests.rs'
read=lambda x:x.read_text();sha=lambda b:hashlib.sha256(b).hexdigest()
source=read(owner);wsource=read(worker);tsource=read(tests)
segments=[]
def part(path,content,start,end):
 assert content.count(start)==1,(str(path),start)
 begin=content.index(start);finish=content.index(end,begin)
 text=content[begin:finish]
 segments.append({'source':str(path.relative_to(root)),'source_sha256':sha(content.encode()),'start_byte':len(content[:begin].encode()),'end_byte':len(content[:finish].encode()),'segment_sha256':sha(text.encode()),'edited_inside_segment':False})
 return text
# These exact ranges deliberately exclude async transport, authorization and store.
defs=part(owner,source,'#[derive(Clone, Debug, Deserialize, Serialize)]\n#[serde(deny_unknown_fields)]\nstruct Pin {','#[derive(Clone, Debug, Deserialize, Serialize)]\n#[serde(deny_unknown_fields)]\nstruct Terminal {')
helpers=part(owner,source,'fn pin(bytes: &[u8]) -> Pin {','fn key(value: &str) -> Result<()> {')
checkers=part(owner,source,'fn diagnostic_exact(value: &Value) -> Result<std::cmp::Ordering> {','struct RuntimeGuards {')
identities=part(worker,wsource,'pub(super) fn core_binding_sha() -> String {','fn valid_digest(text: &str) -> bool {')
sync_tests=tsource[:tsource.index('#[tokio::test]')]
segments.append({'source':str(tests.relative_to(root)),'source_sha256':sha(tsource.encode()),'start_byte':0,'end_byte':len(sync_tests.encode()),'segment_sha256':sha(sync_tests.encode()),'edited_inside_segment':False,'excluded':'one async durable owner test; full Runtime CI owns this integration test'})
manifest=json.loads((native/'SOURCE_BINDING.json').read_bytes())
for rel,pin in manifest['files'].items():
 data=(native/rel).read_bytes();assert len(data)==pin['bytes'] and sha(data)==pin['sha256'],rel
assert (root/'crates/weight-program-native/SOURCE_BINDING.json').read_bytes()==(native/'SOURCE_BINDING.json').read_bytes()
base=root/'src/mcp';q=root/'qualification/owner_bump_floor';q.mkdir(parents=True,exist_ok=True)
(base/'owner_bump_floor_qualification_worker.rs').write_text('use hepta_weight_program_native::json;\nuse serde_json::{json as value,Value};\n'+identities)
(base/'owner_bump_floor_qualification_tests.rs').write_text(sync_tests)
review=r'''
/// Test plumbing: constructs a synthetic frame around a captured operation report.
/// Guard flags in that frame are fixtures, not an observed auth/seccomp execution.
pub fn review(captured: &[u8], retained: &Value) -> Result<Value> {
    let intent = Intent { schema:INTENT_SCHEMA.into(),receipt_id:format!("{ID_PREFIX}{}",core_json::sha(b"owner bump-floor captured-response replay")),
        owner_sha256:core_json::sha(b"synthetic qualification owner"),policy_sha256:core_json::sha(b"synthetic qualification policy"),
        request_id:"captured-response-replay".into(),source_path:"/qualification-only-captured-input".into(),request:pin(captured),
        implementation:json!({"synthetic_outer_worker_frame":true}),planner_only:false};
    let mut reply=json!({"schema":"hepta.weight.native-program-reply.v1","ok":true,"correlation_id":intent.receipt_id,
        "request_sha256":intent.request.sha256,"core_source_binding_sha256":weight_program_worker::core_binding_sha(),
        "named_source_bindings":weight_program_worker::source_bindings(),
        "reported_limits":{"address_space_bytes":768*1024*1024u64,"cpu_seconds":25,"file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0},
        "post_read_guard_applied":true,"authorization_verified_here":false,"durable_receipt":false,"publication_performed":false,
        "production_eligible":false,"operation_report":retained});
    reply["complete_reply_payload_sha256"]=json!(core_json::sha(&serde_json::to_vec(&reply)?));
    let (status,summary,final_bytes)=checked_reply_for_request(&reply,&intent,captured)?;
    ensure!(final_bytes.is_none(),"floor owner checker unexpectedly exposed a checkpoint");
    Ok(json!({"status":status,"summary":summary,"final_checkpoint":null,
        "synthetic_outer_worker_frame":true,"authentication_or_seccomp_executed":false,
        "durable_owner_storage_executed":false,"new_hidden_or_head_calls":0,"new_dp_calls":0,
        "core_source_binding_sha256":weight_program_worker::core_binding_sha(),"owner_named_sources":weight_program_worker::source_bindings()}))
}
'''
(base/'owner_bump_floor_qualification.rs').write_text('''// Generated only by the audited source extraction script; not a server module.
use anyhow::{ensure,Context,Result};
use hepta_weight_program_native::json as core_json;
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
#[path="owner_bump_floor_qualification_worker.rs"] mod weight_program_worker;
#[path="weight_program_gpi.rs"] mod gpi;
#[path="weight_program_bump_floor.rs"] mod bump_floor;
const MAX_REPORT:usize=hepta_weight_program_native::MAX_OUTPUT_BYTES;
const INTENT_SCHEMA:&str="hepta.weight.native-program-intent.v1";
const ID_PREFIX:&str="wpr1_";
'''+defs+helpers+checkers+review+'\n#[cfg(test)]\n#[path="owner_bump_floor_qualification_tests.rs"]\nmod bump_floor_tests;\n')
(q/'main.rs').write_text('''use anyhow::{ensure,Result};
use hepta_weight_program_native::json;
fn main()->Result<()> {
 let args:Vec<_>=std::env::args().collect();ensure!(args.len()==3,"request and retained-report paths required");
 let input=std::fs::read(&args[1])?;let raw=std::fs::read(&args[2])?;
 let result=owner_bump_floor_qualification::review(&input,&json::parse(&raw)?)?;
 println!("{}",serde_json::to_string(&result)?);Ok(())
}
''')
(q/'Cargo.toml').write_text('''[package]
name = "hepta-owner-bump-floor-qualification"
version = "0.1.0"
edition = "2021"
rust-version = "1.95"
publish = false
license = "Apache-2.0"
[dependencies]
anyhow = "=1.0.104"
serde = { version = "=1.0.229", features = ["derive"] }
serde_json = { version = "=1.0.151", features = ["float_roundtrip"] }
hepta-weight-program-native = { path = '''+json.dumps(str(native))+''' }
[lib]
name = "owner_bump_floor_qualification"
path = "../../src/mcp/owner_bump_floor_qualification.rs"
[[bin]]
name = "hepta-owner-bump-floor-qualification"
path = "main.rs"
[workspace]
[profile.release]
overflow-checks = true
panic = "abort"
codegen-units = 1
''')
lock=(native/'Cargo.lock').read_text();insert='''[[package]]
name = "hepta-owner-bump-floor-qualification"
version = "0.1.0"
dependencies = [
 "anyhow",
 "hepta-weight-program-native",
 "serde",
 "serde_json",
]

'''
marker='[[package]]\nname = "hepta-weight-program-native"';assert marker in lock;lock=lock.replace(marker,insert+marker)
(q/'Cargo.lock').write_text(lock)
result={'schema':'hepta.weight.bump-floor.owner-pure-harness-extraction.v1','source_segments':segments,
 'native_source_manifest_sha256':sha((native/'SOURCE_BINDING.json').read_bytes()),'native_source_read_only_reuse':str(native),
 'harness_cargo_lock_sha256':sha(lock.encode()),'full_runtime_compiled_here':False,'async_store_auth_and_worker_isolation_not_extracted':True,
 'files':{str(p.relative_to(root)):{'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in [base/'owner_bump_floor_qualification.rs',base/'owner_bump_floor_qualification_worker.rs',base/'owner_bump_floor_qualification_tests.rs',q/'main.rs',q/'Cargo.toml',q/'Cargo.lock']}}
(q/'EXTRACTION.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result))
