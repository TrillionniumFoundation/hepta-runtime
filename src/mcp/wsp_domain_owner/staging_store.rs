// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private filesystem staging. CURRENT never names a production incumbent.
//! Artifact publication and inverse use the existing native byte publisher.
use super::super::owner_contract::digest;
use super::{
	io::{Directory, Lease},
	types::*,
};
use crate::mcp::{
	weight_artifact,
	weight_tensor::{ExactElementEdit, PatchTensorParams},
};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
pub(super) const ROOT: &str = "wsp-staging-models-v1";
pub(super) const PROFILES: &str = "wsp-staging-profiles-v1";
pub(super) const EVIDENCE: &str = "wsp-staging-evidence-v1";
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Boundary {
	None,
	Intent,
	Artifact,
	AfterRecord,
	Current,
	Done,
}
fn boundary(actual: Boundary, requested: Boundary) -> Result<()> {
	if actual == requested {
		bail!("injected staging interruption")
	}
	Ok(())
}
pub(super) struct Store {
	pub(super) lease: Lease,
	pub(super) state_root: PathBuf,
	pub(super) profile: Profile,
	pub(super) profile_sha: String,
	pub(super) current: State,
	pub(super) current_raw: Vec<u8>,
}
pub(super) fn artifact_path(state: &Path, a: &Artifact) -> PathBuf {
	state
		.join("weight-artifacts-v1")
		.join(&a.id)
		.join("model.safetensors")
}
pub(super) async fn verify_artifact(state: &Path, a: &Artifact) -> Result<()> {
	a.validate()?;
	let (mut f, before, committed) = weight_artifact::open_pinned_artifact(&a.id, state).await?;
	if committed != a.sha256 || before.len() != a.bytes {
		bail!("retained artifact manifest differs")
	}
	f.seek(std::io::SeekFrom::Start(0)).await?;
	let mut h = Sha256::new();
	let mut n = 0u64;
	let mut b = vec![0u8; 1024 * 1024];
	loop {
		let got = f.read(&mut b).await?;
		if got == 0 {
			break;
		}
		n = n
			.checked_add(got as u64)
			.ok_or_else(|| anyhow!("artifact size overflow"))?;
		if n > a.bytes {
			bail!("artifact grew")
		}
		h.update(&b[..got]);
	}
	let actual: String = h.finalize().iter().map(|x| format!("{x:02x}")).collect();
	if n != a.bytes || actual != a.sha256 {
		bail!("complete retained artifact identity differs")
	}
	crate::mcp::rea_files::ensure_unchanged(&before, &f.metadata().await?)?;
	Ok(())
}
fn receipt_artifact(v: &Value) -> Result<Artifact> {
	let a = Artifact {
		id: v["artifact_id"]
			.as_str()
			.ok_or_else(|| anyhow!("artifact ID absent"))?
			.into(),
		sha256: v["sha256"]
			.as_str()
			.ok_or_else(|| anyhow!("artifact SHA absent"))?
			.into(),
		bytes: v["byte_length"]
			.as_u64()
			.ok_or_else(|| anyhow!("artifact extent absent"))?,
	};
	a.validate()?;
	Ok(a)
}
impl Store {
	pub(super) async fn open(state: &Path, principal: &str, r: &Request) -> Result<Self> {
		r.validate()?;
		digest(principal)?;
		let root = Directory::open(state)?;
		let profiles = root.child(PROFILES, false)?;
		let raw = profiles
			.read(&format!("{}.json", r.profile), REQUEST_CAP)?
			.ok_or_else(|| anyhow!("operator staging profile not installed"))?;
		let profile: Profile = decode(&raw)?;
		profile.validate(r, principal)?;
		let profile_sha = sha(&raw);
		let namespace = root.child(ROOT, true)?.lease()?;
		let names = namespace.dir.names(16)?;
		if !names.iter().any(|n| n == principal) && names.len() >= 16 {
			bail!("staging principal count budget")
		}
		let owner = namespace.dir.child(principal, true)?;
		let models = owner.names(16)?;
		if !models.iter().any(|n| n == &profile.model) && models.len() >= 16 {
			bail!("staging model count budget")
		}
		let model = owner.child(&profile.model, true)?;
		drop(namespace);
		let lease = model.lease()?;
		lease.dir.child("requests", true)?;
		lease.dir.child("plans", true)?;
		let current_raw = if let Some(raw) = lease.dir.read("CURRENT.json", RECORD_CAP)? {
			raw
		} else {
			verify_artifact(state, &profile.initial).await?;
			let initial = State {
				schema: "hepta.wsp-staging-state.v1".into(),
				profile_sha256: profile_sha.clone(),
				model: profile.model.clone(),
				principal: principal.into(),
				generation: "1".into(),
				epoch: "0".into(),
				revocation: "0".into(),
				phase: Phase::Seeded,
				last_operation_key: None,
				artifact: profile.initial.clone(),
				parent: None,
				gate: None,
				feature_pipeline_sha256: profile.feature_pipeline_sha256.clone(),
				numerical_profile_sha256: profile.numerical_profile_sha256.clone(),
			};
			let raw = encode(&initial, RECORD_CAP)?;
			lease.dir.immutable("CURRENT.json", &raw)?;
			raw
		};
		let current: State = decode(&current_raw)?;
		current.validate(&profile, &profile_sha)?;
		if let Some(key) = &current.last_operation_key {
			let record = lease
				.dir
				.child("requests", false)?
				.child(&sha(key.as_bytes()), false)?;
			if record.read("AFTER.json", RECORD_CAP)?.as_deref() != Some(current_raw.as_slice()) {
				bail!("staging head has no exact original committed after record")
			}
		}
		verify_artifact(state, &current.artifact).await?;
		Ok(Self {
			lease,
			state_root: state.to_owned(),
			profile,
			profile_sha,
			current,
			current_raw,
		})
	}
	pub(super) fn handle(&self) -> Handle {
		self.current.handle(&self.current_raw)
	}
	pub(super) fn summary(&self) -> Value {
		json!({"handle":self.handle(),"phase":self.current.phase,"artifact_id":self.current.artifact.id,
            "byte_length":self.current.artifact.bytes,"tensor_name":self.profile.tensor_name,
            "allowed_indices":self.profile.allowed_indices,"profile_sha256":self.profile_sha,
            "production_eligible":false,"live_pointer_changed":false,"model_quality_claimed":false,
            "native_state_restoration_claimed":false,
            "scope":"credential-scoped immutable safetensors staging; native byte-gate verification is separate"})
	}
	pub(super) fn require_expected(&self, r: &Request) -> Result<()> {
		if r.expected.as_ref() != Some(&self.handle()) {
			bail!("stale staging generation, revocation, profile or artifact CAS")
		}
		Ok(())
	}
	pub(super) fn base(&self, r: &Request) -> Result<(State, Vec<u8>)> {
		let Some(p) = self.pending()? else {
			self.require_expected(r)?;
			return Ok((self.current.clone(), self.current_raw.clone()));
		};
		if p.key != r.key
			|| p.request_sha256 != sha(&encode(r, REQUEST_CAP)?)
			|| r.expected
				.as_ref()
				.is_none_or(|h| h.record_sha256 != p.before_record_sha256)
		{
			bail!("another original request requires reconciliation")
		}
		let d = self.request_directory(&r.key, false)?;
		if d.read("request.json", REQUEST_CAP)?.as_deref()
			!= Some(encode(r, REQUEST_CAP)?.as_slice())
		{
			bail!("pending request bytes differ")
		}
		let raw = if let Some(b) = d.read("BEFORE.json", RECORD_CAP)? {
			b
		} else {
			self.current_raw.clone()
		};
		let base: State = decode(&raw)?;
		base.validate(&self.profile, &self.profile_sha)?;
		if Some(&base.handle(&raw)) != r.expected.as_ref() {
			bail!("pending original handle differs")
		}
		let after = d.read("AFTER.json", RECORD_CAP)?;
		if self.current_raw != raw && after.as_deref() != Some(self.current_raw.as_slice()) {
			bail!("pending CAS head is neither exact before nor exact after")
		}
		Ok((base, raw))
	}
	pub(super) fn pending(&self) -> Result<Option<Intent>> {
		let Some(raw) = self.lease.dir.read("PENDING.json", RECORD_CAP)? else {
			return Ok(None);
		};
		let p: Intent = decode(&raw)?;
		if p.schema != "hepta.wsp-staging-intent.v1"
			|| p.key.is_empty()
			|| p.key.len() > 128
			|| !p
				.key
				.bytes()
				.all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
		{
			bail!("invalid durable staging intent")
		}
		digest(&p.request_sha256)?;
		digest(&p.before_record_sha256)?;
		Ok(Some(p))
	}
	fn request_directory(&self, key: &str, create: bool) -> Result<Directory> {
		let requests = self.lease.dir.child("requests", false)?;
		let name = sha(key.as_bytes());
		let names = requests.names(OP_LIMIT)?;
		if create && !names.iter().any(|n| n == &name) && names.len() >= OP_LIMIT {
			bail!("staging operation journal exhausted")
		}
		requests.child(&name, create)
	}
	/// Historical receipts never authorize a new mutation from an old handle.
	pub(super) fn historical(&self, r: &Request) -> Result<Option<Value>> {
		let requests = self.lease.dir.child("requests", false)?;
		let name = sha(r.key.as_bytes());
		if !requests.names(OP_LIMIT)?.iter().any(|n| n == &name) {
			return Ok(None);
		}
		let d = requests.child(&name, false)?;
		let encoded = encode(r, REQUEST_CAP)?;
		if d.read("request.json", REQUEST_CAP)?.as_deref() != Some(encoded.as_slice()) {
			bail!("operation key reused for different request")
		}
		let Some(raw) = d.read("DONE.json", RECORD_CAP)? else {
			return Ok(None);
		};
		let mut done: Value = decode(&raw)?;
		done["historical_receipt"] = json!(true);
		done["current"] = self.summary();
		Ok(Some(done))
	}
	pub(super) fn begin(&self, r: &Request, stop: Boundary) -> Result<(Directory, Vec<u8>)> {
		let encoded = encode(r, REQUEST_CAP)?;
		let intent = Intent {
			schema: "hepta.wsp-staging-intent.v1".into(),
			key: r.key.clone(),
			request_sha256: sha(&encoded),
			before_record_sha256: r
				.expected
				.as_ref()
				.ok_or_else(|| anyhow!("expected handle absent"))?
				.record_sha256
				.clone(),
		};
		let raw = encode(&intent, RECORD_CAP)?;
		if let Some(pending) = self.lease.dir.read("PENDING.json", RECORD_CAP)? {
			if pending != raw {
				bail!("another original staging request is pending; no replacement")
			}
		} else {
			self.require_expected(r)?
		}
		let d = self.request_directory(&r.key, true)?;
		d.immutable("request.json", &encoded)?;
		self.lease.dir.immutable("PENDING.json", &raw)?;
		boundary(Boundary::Intent, stop)?;
		Ok((d, raw))
	}
	fn commit(
		&mut self,
		r: &Request,
		d: &Directory,
		pending: &[u8],
		after: &State,
		outcome: &str,
		stop: Boundary,
	) -> Result<Value> {
		let mut committed = after.clone();
		committed.last_operation_key = Some(r.key.clone());
		committed.validate(&self.profile, &self.profile_sha)?;
		let raw = encode(&committed, RECORD_CAP)?;
		d.immutable("AFTER.json", &raw)?;
		boundary(Boundary::AfterRecord, stop)?;
		let before = d
			.read("BEFORE.json", RECORD_CAP)?
			.ok_or_else(|| anyhow!("durable before record missing"))?;
		if sha(&before)
			!= r.expected
				.as_ref()
				.ok_or_else(|| anyhow!("expected handle missing"))?
				.record_sha256
		{
			bail!("before record binding differs")
		}
		self.lease
			.dir
			.compare_replace("CURRENT.json", &before, &raw)?;
		boundary(Boundary::Current, stop)?;
		self.current = committed;
		self.current_raw = raw;
		let result = json!({"schema":"hepta.wsp-staging-result.v1","operation_key":r.key,
            "outcome":outcome,"current":self.summary(),"automatic_retry":false,
            "native_job_submitted":false,"training":false,"production_adoption":false});
		d.immutable("DONE.json", &encode(&result, RECORD_CAP)?)?;
		boundary(Boundary::Done, stop)?;
		self.lease.dir.remove_exact("PENDING.json", pending)?;
		Ok(result)
	}
	pub(super) fn clear_completed_pending(&self, r: &Request) -> Result<()> {
		if let Some(p) = self.pending()? {
			if p.key == r.key {
				let raw = encode(&p, RECORD_CAP)?;
				self.lease.dir.remove_exact("PENDING.json", &raw)?
			}
		}
		Ok(())
	}
	fn retain_before(&self, r: &Request, d: &Directory) -> Result<Vec<u8>> {
		if let Some(raw) = d.read("BEFORE.json", RECORD_CAP)? {
			return Ok(raw);
		}
		self.require_expected(r)?;
		d.immutable("BEFORE.json", &self.current_raw)?;
		Ok(self.current_raw.clone())
	}
	pub(super) async fn plan(
		&mut self,
		r: &Request,
		edits: &[ExactElementEdit],
		stop: Boundary,
	) -> Result<Value> {
		let (base, before) = self.base(r)?;
		if base.phase == Phase::Staged {
			bail!("resolve the current staged candidate before another plan")
		}
		if edits.iter().any(|e| {
			self.profile
				.allowed_indices
				.binary_search(&e.index)
				.is_err()
		}) {
			bail!("edit index is outside the operator-bound tensor window")
		}
		let budget =
			crate::mcp::weight_norm::check_edits(edits, self.profile.maximum_update_l2_norm)?;
		if !budget.within_budget {
			bail!("exact F32 update exceeds the operator radius")
		}
		let params = PatchTensorParams {
			path: artifact_path(&self.state_root, &base.artifact)
				.to_string_lossy()
				.into_owned(),
			expected_sha256: base.artifact.sha256.clone(),
			tensor_name: self.profile.tensor_name.clone(),
			edits: edits.to_vec(),
		};
		let (patch, target, changed) = weight_artifact::preview_with_roots(
			&params,
			&[self.state_root.join("weight-artifacts-v1")],
		)
		.await?;
		if patch.dtype != "F32" {
			bail!("this staging profile supports only exact F32 tensor edits")
		}
		let plan = Plan {
			schema: "hepta.wsp-staging-plan.v1".into(),
			profile_sha256: self.profile_sha.clone(),
			expected: base.handle(&before),
			source: base.artifact.clone(),
			tensor_name: self.profile.tensor_name.clone(),
			edits: edits.to_vec(),
			target_sha256: target,
			changed_bytes: changed,
		};
		let bytes = encode(&plan, REQUEST_CAP)?;
		let id = sha(&bytes);
		let plans = self.lease.dir.child("plans", false)?;
		let names = plans.names(OP_LIMIT)?;
		if !names.iter().any(|n| n == &format!("{id}.json")) && names.len() >= OP_LIMIT {
			bail!("staging plan budget")
		}
		// Validate expected words, dtype and budget before retaining an intent.
		let (d, pending) = self.begin(r, stop)?;
		self.retain_before(r, &d)?;
		plans.immutable(&format!("{id}.json"), &bytes)?;
		let result = json!({"schema":"hepta.wsp-staging-plan-result.v1","plan_sha256":id,"current":self.summary(),
            "target_sha256":plan.target_sha256,"planned_elements":plan.edits.len(),"changed_bytes":changed,
            "artifact_published":false,"model_quality_claimed":false,"native_calls":0});
		if self.current_raw != before {
			bail!("plan changed staging head")
		}
		d.immutable("DONE.json", &encode(&result, RECORD_CAP)?)?;
		self.lease.dir.remove_exact("PENDING.json", &pending)?;
		Ok(result)
	}
	pub(super) async fn staged_edit(
		&mut self,
		r: &Request,
		id: &str,
		stop: Boundary,
	) -> Result<Value> {
		digest(id)?;
		let (base, before) = self.base(r)?;
		if base.phase == Phase::Staged {
			bail!("existing candidate has not been resolved")
		}
		let mut after = base.next(false)?;
		let raw = self
			.lease
			.dir
			.child("plans", false)?
			.read(&format!("{id}.json"), REQUEST_CAP)?
			.ok_or_else(|| anyhow!("exact stored plan absent"))?;
		if sha(&raw) != id {
			bail!("plan commitment differs")
		}
		let p: Plan = decode(&raw)?;
		if p.schema != "hepta.wsp-staging-plan.v1"
			|| p.profile_sha256 != self.profile_sha
			|| p.expected != base.handle(&before)
			|| p.source != base.artifact
			|| p.tensor_name != self.profile.tensor_name
		{
			bail!("plan is not bound to this exact staging head")
		}
		digest(&p.target_sha256)?;
		if p.edits.iter().any(|e| {
			self.profile
				.allowed_indices
				.binary_search(&e.index)
				.is_err()
		}) || !crate::mcp::weight_norm::check_edits(
			&p.edits,
			self.profile.maximum_update_l2_norm,
		)?
		.within_budget
		{
			bail!("stored plan exceeds operator edit window or exact radius")
		}
		let (d, pending) = self.begin(r, stop)?;
		self.retain_before(r, &d)?;
		let artifact = if let Some(effect) = d.read("EFFECT.json", RECORD_CAP)? {
			let a: Artifact = decode(&effect)?;
			verify_artifact(&self.state_root, &a).await?;
			a
		} else {
			let params = PatchTensorParams {
				path: artifact_path(&self.state_root, &base.artifact)
					.to_string_lossy()
					.into_owned(),
				expected_sha256: base.artifact.sha256.clone(),
				tensor_name: p.tensor_name,
				edits: p.edits,
			};
			let v = weight_artifact::apply_with_roots(
				params,
				&[self.state_root.join("weight-artifacts-v1")],
				&self.state_root,
				None,
				None,
			)
			.await?;
			if v["source_sha256"] != base.artifact.sha256
				|| v["changed_bytes"].as_u64() != Some(p.changed_bytes)
			{
				bail!("native artifact source or exact changed-byte count differs")
			}
			let a = receipt_artifact(&v)?;
			verify_artifact(&self.state_root, &a).await?;
			d.immutable("EFFECT.json", &encode(&a, RECORD_CAP)?)?;
			a
		};
		if artifact.sha256 != p.target_sha256 || artifact.bytes != base.artifact.bytes {
			bail!("full candidate differs from the precommitted exact plan")
		}
		boundary(Boundary::Artifact, stop)?;
		after.phase = Phase::Staged;
		after.parent = Some(base.artifact);
		after.artifact = artifact;
		after.gate = None;
		self.commit(r, &d, &pending, &after, "staged_exact_artifact", stop)
	}
	pub(super) async fn rollback(
		&mut self,
		r: &Request,
		proof: Option<GateProof>,
		stop: Boundary,
	) -> Result<Value> {
		let (base, _) = self.base(r)?;
		if !matches!(base.phase, Phase::Staged | Phase::GateVerified) {
			bail!("there is no staged patch to reverse")
		}
		let parent = base
			.parent
			.clone()
			.ok_or_else(|| anyhow!("staged parent absent"))?;
		let mut after = base.next(true)?;
		let (d, pending) = self.begin(r, stop)?;
		self.retain_before(r, &d)?;
		let artifact = if let Some(effect) = d.read("EFFECT.json", RECORD_CAP)? {
			let a: Artifact = decode(&effect)?;
			verify_artifact(&self.state_root, &a).await?;
			a
		} else {
			let v =
				weight_artifact::restore_with_state(&base.artifact.id, &self.state_root).await?;
			let a = receipt_artifact(&v)?;
			verify_artifact(&self.state_root, &a).await?;
			d.immutable("EFFECT.json", &encode(&a, RECORD_CAP)?)?;
			a
		};
		if artifact.sha256 != parent.sha256 || artifact.bytes != parent.bytes {
			bail!("inverse did not restore every parent byte")
		}
		boundary(Boundary::Artifact, stop)?;
		let rejected = proof.is_some();
		after.phase = Phase::Restored;
		after.artifact = artifact;
		after.parent = None;
		after.gate = proof;
		self.commit(
			r,
			&d,
			&pending,
			&after,
			if rejected {
				"native_verify_not_pass_parent_bytes_restored_native_rollback_pending"
			} else {
				"all_parent_bytes_restored"
			},
			stop,
		)
	}
	pub(super) async fn gate_accepted(
		&mut self,
		r: &Request,
		proof: GateProof,
		stop: Boundary,
	) -> Result<Value> {
		let (base, _) = self.base(r)?;
		if base.phase != Phase::Staged {
			bail!("native gate must bind a staged candidate")
		}
		let mut after = base.next(false)?;
		let (d, pending) = self.begin(r, stop)?;
		self.retain_before(r, &d)?;
		verify_artifact(&self.state_root, &base.artifact).await?;
		after.phase = Phase::GateVerified;
		after.gate = Some(proof);
		self.commit(
			r,
			&d,
			&pending,
			&after,
			"native_verify_risk_pass_bound_to_original_frame_quality_authority_separate",
			stop,
		)
	}
	pub(super) fn retain_verification_intent(&self, r: &Request, stop: Boundary) -> Result<()> {
		let (d, _) = self.begin(r, stop)?;
		self.retain_before(r, &d)?;
		Ok(())
	}
	pub(super) async fn inspect(&self, offset: u16, limit: u16) -> Result<Value> {
		if usize::from(offset) > self.profile.allowed_indices.len() {
			bail!("inspect offset exceeds operator window")
		}
		let (mut file, before, committed) =
			weight_artifact::open_pinned_artifact(&self.current.artifact.id, &self.state_root)
				.await?;
		if committed != self.current.artifact.sha256 {
			bail!("inspect artifact commitment changed")
		}
		let report =
			crate::mcp::rea_model::inspect_tensor_descriptor(&mut file, &self.profile.tensor_name)
				.await?;
		let tensor = &report["result"]["tensor"];
		if tensor["dtype"] != "F32" || tensor["storage_length_verified"] != true {
			bail!("staging inspect requires verified F32 extent")
		}
		let offset_bytes = tensor["file_offset"]
			.as_u64()
			.ok_or_else(|| anyhow!("tensor offset absent"))?;
		let length = tensor["byte_length"]
			.as_u64()
			.ok_or_else(|| anyhow!("tensor length absent"))?;
		let mut words = Vec::new();
		for index in self
			.profile
			.allowed_indices
			.iter()
			.skip(usize::from(offset))
			.take(usize::from(limit))
		{
			let rel = index
				.checked_mul(4)
				.ok_or_else(|| anyhow!("element offset overflow"))?;
			if rel > length || length - rel < 4 {
				bail!("operator element outside actual tensor")
			}
			file.seek(std::io::SeekFrom::Start(
				offset_bytes
					.checked_add(rel)
					.ok_or_else(|| anyhow!("file offset overflow"))?,
			))
			.await?;
			let mut word = [0u8; 4];
			file.read_exact(&mut word).await?;
			if !f32::from_le_bytes(word).is_finite() {
				bail!("nonfinite original staging element")
			}
			words.push(json!({"index":index,"exact_le_hex":word.iter().map(|x|format!("{x:02x}")).collect::<String>()}));
		}
		crate::mcp::rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
		let mut result = self.summary();
		result["editable_words"] = json!(words);
		result["pending_original"] = json!(self.pending()?);
		result["native_calls"] = json!(0);
		result["offset"] = json!(offset);
		result["next_offset"] = json!((usize::from(offset) + usize::from(limit)
			< self.profile.allowed_indices.len())
		.then_some(usize::from(offset) + usize::from(limit)));
		Ok(result)
	}
}
