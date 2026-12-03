"""Byte-identical shipping semantic checker extraction; no auth/transport/store.

The async durable tests stay in the shipping Runtime and are not part of this
small crate. No synthetic worker frame is manufactured by review().
"""
import argparse, hashlib, json
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('root');a=p.parse_args()
root=Path(a.root).resolve();native=root/'crates/weight-program-native';base=root/'src/mcp'
sha=lambda b:hashlib.sha256(b).hexdigest()
segments=[]
def part(path,start,end):
 raw=path.read_bytes();text=raw.decode();assert text.count(start)==1
 begin=text.index(start);finish=text.index(end,begin);piece=text[begin:finish]
 segments.append(dict(source=str(path.relative_to(root)),source_sha256=sha(raw),start_byte=len(text[:begin].encode()),
  end_byte=len(text[:finish].encode()),segment_sha256=sha(piece.encode()),edited_inside_segment=False))
 return piece
owner=base/'weight_program.rs';worker=base/'weight_program_worker.rs'
defs=part(owner,'#[derive(Clone, Debug, Deserialize, Serialize)]\n#[serde(deny_unknown_fields)]\nstruct Pin {',
 '#[derive(Clone, Debug, Deserialize, Serialize)]\n#[serde(deny_unknown_fields)]\nstruct Terminal {')
helpers=part(owner,'fn pin(bytes: &[u8]) -> Pin {','fn key(value: &str) -> Result<()> {')
checkers=part(owner,'fn diagnostic_exact(value: &Value) -> Result<std::cmp::Ordering> {','struct RuntimeGuards {')
identities=part(worker,'pub(super) fn core_binding_sha() -> String {','fn valid_digest(text: &str) -> bool {')
old=base/'weight_program_bump_floor_tests.rs';ts=old.read_text();end=ts.index('#[tokio::test]');sync=ts[:end]
segments.append(dict(source=str(old.relative_to(root)),source_sha256=sha(ts.encode()),start_byte=0,end_byte=len(sync.encode()),
 segment_sha256=sha(sync.encode()),edited_inside_segment=False,excluded='async storage test stays in Runtime CI'))
manifest_raw=(native/'SOURCE_BINDING.json').read_bytes();manifest=json.loads(manifest_raw)
for rel,pin in manifest['files'].items():
 b=(native/rel).read_bytes();assert len(b)==pin['bytes'] and sha(b)==pin['sha256'],rel
q=root/'qualification/owner_composed';q.mkdir(parents=True,exist_ok=True)
(base/'owner_composed_qualification_worker.rs').write_text('use hepta_weight_program_native::json;\nuse serde_json::{json as value,Value};\n'+identities)
(base/'owner_composed_qualification_floor_tests.rs').write_text(sync)
wrapper='// Generated qualification wrapper; no server/auth/seccomp/storage execution.\n#![allow(dead_code)]\nuse anyhow::{ensure,Context,Result};\nuse hepta_weight_program_native::json as core_json;\nuse serde::{Deserialize,Serialize};\nuse serde_json::{json,Value};\n#[path="owner_composed_qualification_worker.rs"] mod weight_program_worker;\n#[path="weight_program_gpi.rs"] mod gpi;\n#[path="weight_program_bump_floor.rs"] mod bump_floor;\n#[path="weight_program_composed.rs"] mod composed;\nconst MAX_REPORT:usize=hepta_weight_program_native::MAX_OUTPUT_BYTES;\nconst INTENT_SCHEMA:&str="hepta.weight.native-program-intent.v1";\nconst ID_PREFIX:&str="wpr1_";\n'
review='\n/// Runs only shipping semantic/captured-byte checks. Authentication and isolation\n/// are deliberately absent; limits are fixtures, not observed OS limits.\npub fn review(captured:&[u8],retained:&Value)->Result<Value> {\n ensure!(!captured.is_empty() && captured.len()<=hepta_weight_program_native::MAX_INPUT_BYTES,"captured extent");\n let intent=Intent {schema:INTENT_SCHEMA.into(),receipt_id:"semantic-qualification-only".into(),\n  owner_sha256:core_json::sha(b"unexecuted-owner-fixture"),policy_sha256:core_json::sha(b"unexecuted-policy-fixture"),\n  request_id:"retained-composed-reply".into(),source_path:"/private/captured-composed-request".into(),\n  request:pin(captured),implementation:Value::Null,planner_only:false};\n let limits=json!({"address_space_bytes":768*1024*1024u64,"cpu_seconds":25,\n  "file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0});\n let (status,summary,final_bytes)=composed::checked(retained,&limits,&intent)?;\n composed::check_request(retained,captured,&intent.request.sha256)?;\n let final_bytes=final_bytes.context("composed retained result has no complete final bytes")?;\n Ok(json!({"schema":"hepta.weight.composed-pure-owner-replay.v1","status":status,\n  "captured_request_sha256":intent.request.sha256,"retained_report_sha256":core_json::sha(&serde_json::to_vec(retained)?),\n  "final_checkpoint_sha256":core_json::sha(&final_bytes),"final_checkpoint_bytes":final_bytes.len(),\n  "shipping_validator_summary_after_assumed_preconditions":summary,\n  "limits_are_test_fixtures":true,"synthetic_worker_frame_manufactured":false,\n  "authentication_or_seccomp_executed":false,"durable_owner_storage_executed":false,\n  "full_runtime_build_claimed":false,"source_law_or_summary_derivation_proved":false,\n  "new_nn_calls":0,"new_dp_calls":0,"new_qr_calls":0,\n  "core_source_binding_sha256":weight_program_worker::core_binding_sha(),"named_sources":weight_program_worker::source_bindings()}))\n}\n'
(base/'owner_composed_qualification.rs').write_text(wrapper+defs+helpers+checkers+review+
 '\n#[cfg(test)]\n#[path="owner_composed_qualification_floor_tests.rs"]\nmod bump_floor_tests;\n')
(q/'main.rs').write_text('use anyhow::{ensure,Result};\nuse hepta_weight_program_native::json;\nfn main()->Result<()> {\n let args:Vec<_>=std::env::args().collect();ensure!(args.len()==3,"request and retained-report paths required");\n let input=std::fs::read(&args[1])?;let raw=std::fs::read(&args[2])?;\n ensure!(raw.len()<=hepta_weight_program_native::MAX_OUTPUT_BYTES,"complete retained report bound");\n let result=owner_composed_qualification::review(&input,&json::parse(&raw)?)?;\n println!("{}",serde_json::to_string(&result)?);Ok(())\n}\n')
(q/'Cargo.toml').write_text('[package]\nname = "hepta-owner-composed-qualification"\nversion = "0.1.0"\nedition = "2021"\nrust-version = "1.95"\npublish = false\nlicense = "Apache-2.0"\n[dependencies]\nanyhow = "=1.0.104"\nserde = { version = "=1.0.229", features = ["derive"] }\nserde_json = { version = "=1.0.151", features = ["float_roundtrip"] }\nhepta-weight-program-native = { path = "../../crates/weight-program-native" }\n[lib]\nname = "owner_composed_qualification"\npath = "../../src/mcp/owner_composed_qualification.rs"\n[[bin]]\nname = "hepta-owner-composed-qualification"\npath = "main.rs"\n[workspace]\n[profile.release]\noverflow-checks = true\npanic = "abort"\ncodegen-units = 1\n')
lock=(native/'Cargo.lock').read_text();insert='[[package]]\nname = "hepta-owner-composed-qualification"\nversion = "0.1.0"\ndependencies = [\n "anyhow",\n "hepta-weight-program-native",\n "serde",\n "serde_json",\n]\n\n'
marker='[[package]]\nname = "hepta-weight-program-native"';assert marker in lock;lock=lock.replace(marker,insert+marker)
(q/'Cargo.lock').write_text(lock)
files=[base/'owner_composed_qualification.rs',base/'owner_composed_qualification_worker.rs',
 base/'owner_composed_qualification_floor_tests.rs',q/'main.rs',q/'Cargo.toml',q/'Cargo.lock']
record=dict(schema='hepta.weight.composed-owner-byte-identical-extraction.v1',source_segments=segments,
 native_source_manifest_sha256=sha(manifest_raw),harness_cargo_lock_sha256=sha(lock.encode()),
 async_store_auth_and_worker_isolation_extracted=False,full_runtime_compiled_here=False,
 files={str(f.relative_to(root)):dict(bytes=f.stat().st_size,sha256=sha(f.read_bytes())) for f in files})
(q/'EXTRACTION.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
print(json.dumps({'extracted_files':len(files),'source_segments':len(segments),'manifest_sha256':sha(manifest_raw)}))
