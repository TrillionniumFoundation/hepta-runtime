# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create a separate, exact-source lint amendment; never modify the old tree."""
from pathlib import Path
import difflib, hashlib, json
BASE=Path("/dev/shm/wsp_f64_lint_fix_5177_v1")
OLD=BASE/"old"/"overlay"; NEW=BASE/"new"; NEW.mkdir()
def pin(b): return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def rep(s,a,b):
    assert s.count(a)==1,(a,s.count(a))
    return s.replace(a,b)
def cfg(s,d,c): return rep(s,d,"#[cfg("+c+")]\n"+d)
P="src/mcp/wsp_domain_owner/"; changes={}
def put(rel,s):
    b=s.encode(); old=(OLD/rel).read_bytes(); assert b!=old
    p=NEW/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
    changes[rel]={"before":pin(old),"after":pin(b),"diff":''.join(difflib.unified_diff(old.decode().splitlines(True),s.splitlines(True),fromfile="old/"+rel,tofile="new/"+rel))}
def read(f): return (OLD/P/f).read_text()
s=read("mod.rs")
s=rep(s,"pub(crate) mod runtime_entry;","// runtime_entry.rs remains an unintegrated dispatch design, outside this module graph.\n// No qualified durable ModelStore consumes that seam. The operator-only F64 chain\n// below does not turn this deferred production requirement into a completed owner.")
put(P+"mod.rs",s)
s=read("owner_contract.rs")
s=rep(s,"//! fence. A JSON request or this pure module cannot supply that authority.","//! fence. A JSON request or this pure module cannot supply that authority.\n//! Snapshot admission and recovery are test-only reference decisions; the live\n//! F32 staging and isolated F64 owner use their own concrete storage contracts.")
for d in ["pub enum EffectPhase {","pub struct PendingIdentity {","pub struct Snapshot {","pub enum Admission {","impl PartialEq for PendingIdentity {","impl Eq for PendingIdentity {}","pub fn admit(","pub fn restored_counters(","pub enum RecoveryDecision {","pub struct RecoveryFacts {","pub fn recover(facts: &RecoveryFacts) -> RecoveryDecision {"]:
    s=cfg(s,d,"test")
put(P+"owner_contract.rs",s)
s="// Copyright 2026 Muvon Un Limited\n"+read("staging.rs")
s=rep(s,"use anyhow::{bail, Context, Result};",'use anyhow::{bail, Result};\n#[cfg(target_os = "linux")]\nuse anyhow::Context;')
s=rep(s,"pub use types::{Handle, Operation, Request};",'pub use types::Request;\n#[cfg(target_os = "linux")]\nuse types::Operation;\n#[cfg(all(test, target_os = "linux"))]\nuse types::Handle;')
s=rep(s,"if proof.semantics.disposition == super::native_domain_verify::Disposition::RiskPass {","if !proof.semantics.disposition.requires_artifact_rollback() {")
put(P+"staging.rs",s)
s="// Copyright 2026 Muvon Un Limited\n"+read("staging_types.rs")
s=rep(s,"use anyhow::{anyhow, bail, Result};",'use anyhow::{bail, Result};\n#[cfg(target_os = "linux")]\nuse anyhow::anyhow;')
s=cfg(s,"use sha2::{Digest, Sha256};",'target_os = "linux"')
for d in ["pub(super) const RECORD_CAP: usize = 64 * 1024;","pub(super) const OP_LIMIT: usize = 64;","pub(super) fn sha(b: &[u8]) -> String {","pub(super) fn decode<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {","pub(super) struct Artifact {","impl Artifact {","pub(super) struct NativeAuthority {","impl NativeAuthority {","pub(super) struct Profile {","impl Profile {","pub(super) enum Phase {","pub(super) struct GateProof {","pub(super) struct State {","impl State {","pub(super) struct Plan {","pub(super) struct Intent {","pub(super) struct EvidenceManifest {"]:
    s=cfg(s,d,'target_os = "linux"')
s=rep(s,'''			Operation::Inspect { offset, limit } => {
				if *offset > 1024 || *limit == 0 || *limit > 256 {
					bail!("inspect page must contain 1..256 elements")
				}
			}
			Operation::Plan { edits } => {
				if edits.is_empty()
					|| edits.len() > 1024
					|| edits
						.iter()
						.any(|e| e.expected_hex.len() != 8 || e.replacement_hex.len() != 8)
				{
					bail!("this staging profile admits 1..1024 exact F32 edits")
				}
			}''','''			Operation::Inspect { offset, limit }
				if *offset > 1024 || *limit == 0 || *limit > 256 =>
			{
				bail!("inspect page must contain 1..256 elements")
			}
			Operation::Plan { edits }
				if edits.is_empty()
					|| edits.len() > 1024
					|| edits
						.iter()
						.any(|e| e.expected_hex.len() != 8 || e.replacement_hex.len() != 8) =>
			{
				bail!("this staging profile admits 1..1024 exact F32 edits")
			}''')
put(P+"staging_types.rs",s)
s=read("native_receipt_adapter.rs")
for d in ["use anyhow::{bail, Context, Result};","use serde::Deserialize;","use sha2::{Digest, Sha256};","use super::owner_contract::{decimal, digest};","struct RawGateReturn {","pub struct VerifiedGateReturn {","impl VerifiedGateReturn {","fn bytes_1024(hex: &str) -> Result<[u8; 1024]> {","fn sha(raw: &[u8]) -> String {","fn decode_bound("]:
    s=cfg(s,d,'any(target_os = "linux", test)')
for d in ["use std::time::Duration;","use crate::mcp::runtime::jobs::ProcessStartParams;","use crate::native::{self, NativeJobOutcome};","pub async fn observe_original("]:
    s=cfg(s,d,'target_os = "linux"')
for line in ["\tcall_binding: ExpectedGateReturn,","\tafter_sha256: String,","\tpub(crate) fn call_binding(&self) -> &ExpectedGateReturn {","\tpub(crate) fn returned_state(&self) -> &[u8; 1024] {","\tpub fn after_sha256(&self) -> &str {"]:
    s=rep(s,line,'\t#[cfg(target_os = "linux")]\n'+line)
s=rep(s,"\tpub fn accepted_state(&self) -> Option<&[u8; 1024]> {","\t// Fixture convenience only; production joins full frame semantics instead.\n\t#[cfg(test)]\n\tpub fn accepted_state(&self) -> Option<&[u8; 1024]> {")
for line in ["\t\tcall_binding: expected.clone(),","\t\tafter_sha256: r.state_after_sha256,"]:
    s=rep(s,line,'\t\t#[cfg(target_os = "linux")]\n'+line)
put(P+"native_receipt_adapter.rs",s)
s=read("native_domain_verify.rs")
s=rep(s,"use super::native_receipt_adapter::{ExpectedGateReturn, VerifiedGateReturn};",'use super::native_receipt_adapter::ExpectedGateReturn;\n#[cfg(target_os = "linux")]\nuse super::native_receipt_adapter::VerifiedGateReturn;')
s=rep(s,"use super::owner_contract::{decimal, digest};","use super::owner_contract::{decimal, digest, EVENT_BYTES, STATE_BYTES};")
s=rep(s,"pub(crate) const STATE_BYTES: usize = 1024;\npub(crate) const EVENT_BYTES: usize = 2048;\n","")
s=cfg(s,"fn same_expected(a: &ExpectedGateReturn, b: &ExpectedGateReturn) -> bool {",'target_os = "linux"')
s=rep(s,"self.native_rollback_pending != (self.disposition != Disposition::RiskPass)","self.native_rollback_pending != self.disposition.requires_artifact_rollback()")
s=rep(s,"native_rollback_pending: self.decision != Disposition::RiskPass,","native_rollback_pending: self.decision.requires_artifact_rollback(),")
s=rep(s,"\texpected: ExpectedGateReturn,\n\tbefore: [u8; STATE_BYTES],",'\t#[cfg(target_os = "linux")]\n\texpected: ExpectedGateReturn,')
s=rep(s,"\t\t\texpected: expected.clone(),\n\t\t\tbefore,",'\t\t\t#[cfg(target_os = "linux")]\n\t\t\texpected: expected.clone(),')
for line in ["\tpub(crate) fn feature_pipeline_sha256(&self) -> String {","\tpub(crate) fn numerical_profile_sha256(&self) -> String {","\tpub(crate) fn expected_after_sha256(&self) -> String {","\tpub(crate) fn join_original("]:
    s=rep(s,line,'\t#[cfg(target_os = "linux")]\n'+line)
for d in ["pub(crate) struct VerifiedDomainVerify {","impl VerifiedDomainVerify {"]:
    s=cfg(s,d,'target_os = "linux"')
s=cfg(s,"pub(crate) fn require_current_staging_bridge() -> Result<()> {",'any(target_os = "linux", test)')
put(P+"native_domain_verify.rs",s)
s=read("f64_native_chain/owner.rs")
s=rep(s,'''	let v = crate::mcp::rea_evidence::parse_unique_json(context)?;
	Ok(ExpectedGateReturn {
		protocol_sha256: field(&v, "source_protocol_sha256")?,''','''	let v = crate::mcp::rea_evidence::parse_unique_json(context)?;
	let protocol_sha256 = field(&v, "source_protocol_sha256")?;
	if protocol_sha256 != super::rollback::PROTOCOL {
		bail!("fixed qualified native domain protocol required")
	}
	Ok(ExpectedGateReturn {
		protocol_sha256,''')
s=rep(s,'''		&plan.support,
	)?;
	let worker''','''		&plan.support,
	)?;
	if pair.changed != plan.support {
		bail!("exact changed continuation-bias support differs")
	}
	let worker''')
s+='''\n#[cfg(test)]
#[path = "lint_amendment_tests.rs"]
mod lint_amendment_tests;
'''
put(P+"f64_native_chain/owner.rs",s)
s=rep(read("f64_native_chain/journal.rs"),"\t\t.create(true)\n","\t\t.create(true)\n\t\t.truncate(false)\n")
put(P+"f64_native_chain/journal.rs",s)
s=rep(read("f64_native_chain/packet.rs"),"expected.patch.len() % 24 != 0","!expected.patch.len().is_multiple_of(24)")
put(P+"f64_native_chain/packet.rs",s)
test='''// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! New lint-amendment controls only: no Runtime job, native image or model call.
use super::*;

#[test]
fn amended_gate_context_requires_fixed_protocol_before_any_native_call() {
	let request: ProcessStartParams = serde_json::from_value(serde_json::json!({
		"host": "rog",
		"executable": "/not-executed",
		"args": [],
		"env": {},
		"idempotency_key": "lint-amendment-no-launch"
	}))
	.unwrap();
	let call = Call {
		request,
		spec: File {
			path: "/not-read".into(),
			pin: Pin { bytes: 1, sha256: "1".repeat(64) },
		},
		context: None,
	};
	let spec = Spec {
		schema: "unused-pure-helper".into(),
		ordinal: "2".into(),
		kind: "gate".into(),
		claim_directory: "/not-created".into(),
		python_image_sha256: "1".repeat(64),
		worker_sha256: "2".repeat(64),
		image_path: "/not-loaded".into(),
		image_pin: Pin { bytes: 1, sha256: super::super::rollback::GATE_SHA.into() },
		input0_hex: "00".repeat(1024),
		input1_hex: "00".repeat(2048),
		output_bytes: "1024".into(),
		context_path: None,
	};
	let mut context = serde_json::json!({
		"source_protocol_sha256": super::super::rollback::PROTOCOL,
		"controller_authority_sha256": "3".repeat(64),
		"ndu_authority_sha256": "4".repeat(64)
	});
	let raw = serde_json::to_vec(&context).unwrap();
	assert_eq!(expected(&call, &spec, &raw).unwrap().protocol_sha256,
		super::super::rollback::PROTOCOL);
	context["source_protocol_sha256"] = serde_json::json!("5".repeat(64));
	assert!(expected(&call, &spec, &serde_json::to_vec(&context).unwrap()).is_err());
}

#[tokio::test]
async fn amended_lock_preserves_preexisting_bytes() {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().join("claim");
	let guard = journal::lock(&root).await.unwrap();
	drop(guard);
	let lock_path = root.join("OWNER.lock");
	tokio::fs::write(&lock_path, b"retained-lock-marker").await.unwrap();
	let guard = journal::lock(&root).await.unwrap();
	assert_eq!(tokio::fs::read(&lock_path).await.unwrap(), b"retained-lock-marker");
	drop(guard);
}
'''
rel=P+"f64_native_chain/lint_amendment_tests.rs";p=NEW/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(test)
changes[rel]={"before":None,"after":pin(test.encode()),"diff":''.join(difflib.unified_diff([],test.splitlines(True),fromfile="/dev/null",tofile="new/"+rel))}
(BASE/"CHANGES.json").write_text(json.dumps(changes,indent=2,ensure_ascii=False)+"\n")
(BASE/"FULL.diff").write_text("".join(x["diff"] for x in changes.values()))
print(json.dumps({"changed":len(changes),"new_tests":2,"old_tests_edited":0,"Rust_executed":0,"paths":list(changes)}))
