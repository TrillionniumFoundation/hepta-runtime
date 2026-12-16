// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed scope-2 VERIFY frame semantics, separate from transport authority.
//! Raw bytes yield diagnostics only. A fresh original-call join consumes the
//! existing opaque VerifiedGateReturn; fixtures cannot construct that witness.
//! This module does not qualify an owner executable, edit a model, or prove
//! that a generic F32 safetensors artifact implements the fit53 F64 profile.
use super::native_receipt_adapter::ExpectedGateReturn;
#[cfg(target_os = "linux")]
use super::native_receipt_adapter::VerifiedGateReturn;
use super::owner_contract::{decimal, digest, EVENT_BYTES, STATE_BYTES};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const BINDINGS: usize = 24;
const PROFILE: &str = "fixed-fit53-renewal-f64";
const SOURCE_PROTOCOL: &str = "214db76bd9443fa92df354c5eea9ecdef1d35c6f929ca8836d4743a127bda985";
const IMAGE: &str = "b51ae0709c8cc7b1d132ae41e15f20cee119d0a74e78be1667aa740119f9b428";
const CONTROLLER_IMAGE: &str = "5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c";
const NDU_IMAGE: &str = "318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5";
const MAGNITUDE: i64 = 1i64 << 55;
const STATE_MAGIC: [u8; 8] = *b"WSPDOM1\0";
const EVENT_MAGIC: [u8; 8] = *b"WSPDEV1\0";
const CONTROLLER_MAGIC: [u8; 8] = *b"WSPTXV1\0";
const RISK_MAGIC: [u8; 8] = *b"WSPRSK1\0";

fn sha(b: &[u8]) -> String {
	Sha256::digest(b)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
fn get(b: &[u8], at: usize) -> u64 {
	u64::from_le_bytes([
		b[at],
		b[at + 1],
		b[at + 2],
		b[at + 3],
		b[at + 4],
		b[at + 5],
		b[at + 6],
		b[at + 7],
	])
}
fn put(b: &mut [u8], at: usize, v: u64) {
	b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn zero(b: &[u8]) -> bool {
	b.iter().all(|v| *v == 0)
}
fn exact_hex<const N: usize>(s: &str) -> Result<[u8; N]> {
	if s.len() != N * 2 {
		bail!("exact canonical hex extent required")
	}
	let mut out = [0; N];
	let nibble = |b: u8| -> Result<u8> {
		match b {
			b'0'..=b'9' => Ok(b - b'0'),
			b'a'..=b'f' => Ok(b - b'a' + 10),
			_ => bail!("lower-case byte hex required"),
		}
	};
	for (dst, p) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
		*dst = nibble(p[0])? * 16 + nibble(p[1])?
	}
	Ok(out)
}
#[cfg(target_os = "linux")]
fn same_expected(a: &ExpectedGateReturn, b: &ExpectedGateReturn) -> bool {
	a.protocol_sha256 == b.protocol_sha256
		&& a.qualified_image_sha256 == b.qualified_image_sha256
		&& a.before_state_sha256 == b.before_state_sha256
		&& a.event_sha256 == b.event_sha256
		&& a.event_manifest_sha256 == b.event_manifest_sha256
		&& a.original_request_digest == b.original_request_digest
		&& a.controller_authority_sha256 == b.controller_authority_sha256
		&& a.ndu_authority_sha256 == b.ndu_authority_sha256
}

/// Serializable persisted metadata, never an authorization witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Disposition {
	ProtocolRefused,
	RiskPass,
	RiskFail,
	RiskUnresolved,
}
impl Disposition {
	fn verdict(self) -> Option<u64> {
		match self {
			Self::ProtocolRefused => None,
			Self::RiskPass => Some(1),
			Self::RiskFail => Some(2),
			Self::RiskUnresolved => Some(3),
		}
	}
	fn phase(self) -> Option<u64> {
		match self {
			Self::ProtocolRefused => None,
			Self::RiskPass => Some(4),
			Self::RiskFail | Self::RiskUnresolved => Some(6),
		}
	}
	pub(crate) fn requires_artifact_rollback(self) -> bool {
		self != Self::RiskPass
	}
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Semantics {
	pub disposition: Disposition,
	pub native_phase: Option<String>,
	pub native_verdict: Option<String>,
	pub native_sequence: Option<String>,
	pub native_active_generation: Option<String>,
	pub native_high_water: Option<String>,
	pub native_candidate_generation: Option<String>,
	pub native_parent_generation: Option<String>,
	pub native_epoch: Option<String>,
	pub native_revocation: Option<String>,
	pub native_rollback_pending: bool,
}
impl Semantics {
	/// Validate a retained record; this cannot mint a fresh observed terminal.
	pub(crate) fn validate_record(&self, full_return: &str) -> Result<()> {
		let status = decimal(full_return)?;
		if status != 1024 {
			if self.disposition != Disposition::ProtocolRefused
				|| self.native_phase.is_some()
				|| self.native_verdict.is_some()
				|| self.native_sequence.is_some()
				|| self.native_active_generation.is_some()
				|| self.native_high_water.is_some()
				|| self.native_candidate_generation.is_some()
				|| self.native_parent_generation.is_some()
				|| self.native_epoch.is_some()
				|| self.native_revocation.is_some()
				|| !self.native_rollback_pending
			{
				bail!("protocol refusal is not a successful native state transition")
			}
			return Ok(());
		}
		let read = |v: &Option<String>| -> Result<u64> {
			decimal(
				v.as_deref()
					.context("complete native VERIFY header required")?,
			)
		};
		if Some(read(&self.native_phase)?) != self.disposition.phase()
			|| Some(read(&self.native_verdict)?) != self.disposition.verdict()
		{
			bail!("native VERIFY disposition differs")
		}
		let seq = read(&self.native_sequence)?;
		let active = read(&self.native_active_generation)?;
		let high = read(&self.native_high_water)?;
		let candidate = read(&self.native_candidate_generation)?;
		let parent = read(&self.native_parent_generation)?;
		read(&self.native_epoch)?;
		read(&self.native_revocation)?;
		if seq < 2
			|| active == 0
			|| parent != active
			|| candidate <= active
			|| candidate != high
			|| self.native_rollback_pending != self.disposition.requires_artifact_rollback()
		{
			bail!("invalid complete native VERIFY generation or rollback disposition")
		}
		Ok(())
	}
}
/// Explicitly untrusted byte-analysis output. No native observation is implied.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct RetainedByteAnalysis {
	pub full_u64_return: String,
	pub returned_bytes_sha256: String,
	pub semantics: Semantics,
	pub fresh_native_terminal_observed: bool,
	pub model_quality_claimed: bool,
}

/// Private operator-resolved bytes, never an MCP request argument. Its hash
/// must match ExpectedGateReturn.event_manifest_sha256. owner_closure_sha256
/// identifies an external qualification obligation; this parser does not
/// certify that executable/source closure merely because this field matches.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameManifest {
	schema: String,
	profile: String,
	source_protocol_sha256: String,
	qualified_image_sha256: String,
	controller_image_sha256: String,
	ndu_image_sha256: String,
	original_request_digest: String,
	owner_closure_sha256: String,
	controller_authority_sha256: String,
	ndu_authority_sha256: String,
	bindings: [String; BINDINGS],
	before_hex: String,
	event_hex: String,
	old_controller_sha256: String,
	expected_after_sha256: String,
}
pub(crate) struct PreparedVerify {
	#[cfg(target_os = "linux")]
	expected: ExpectedGateReturn,
	event: [u8; EVENT_BYTES],
	after: [u8; STATE_BYTES],
	decision: Disposition,
	owner_closure_sha256: String,
}
fn controller_valid(c: &[u8], bindings: &[[u8; 32]; BINDINGS]) -> Result<bool> {
	if c.len() != 800
		|| c[..8] != CONTROLLER_MAGIC
		|| get(c, 8) != 1
		|| get(c, 24) != 8
		|| get(c, 48) != 1
	{
		bail!("full original controller VERIFY identity differs")
	}
	let phase = get(c, 16);
	let mask = get(c, 32);
	let failure = get(c, 40);
	let failed = get(c, 56);
	if !matches!(phase, 6 | 8) {
		bail!("original controller is not VERIFY terminal")
	}
	if phase == 6 {
		if mask != 7 || failure != 0 || failed != 0 {
			bail!("original controller PASS frame differs")
		}
	} else if mask != 3 || !matches!(failure, 2 | 3) || failed != 4 {
		bail!("original controller objective failure frame differs")
	}
	for (i, binding) in bindings.iter().enumerate().take(17) {
		let at = 64 + 32 * i;
		if c[at..at + 32] != binding[..] || zero(&c[at..at + 32]) {
			bail!("original controller binding differs at {i}")
		}
	}
	if zero(&c[608..640]) {
		bail!("original controller receipt missing")
	}
	for i in 0..3 {
		let at = 640 + 32 * i;
		if zero(&c[at..at + 32]) == ((mask & (1 << i)) != 0) {
			bail!("original controller gate receipt mask differs")
		}
	}
	if !zero(&c[736..768]) {
		bail!("VERIFY controller already carries rollback receipt")
	}
	// Match the qualified validator exactly: it requires an edit receipt for
	// phase 6, but does not add that condition to phase 8.
	if phase == 6 && zero(&c[768..800]) {
		bail!("original verified edit receipt missing")
	}
	Ok(phase == 8)
}
fn risk(e: &[u8]) -> Result<Disposition> {
	let head = [u64::from_le_bytes(RISK_MAGIC), 1, 32, 4, 16, 64, 64, 64];
	for (i, v) in head.iter().enumerate() {
		if get(e, 1696 + 8 * i) != *v {
			bail!("exact risk domain header differs")
		}
	}
	let (mut lower_sum, mut upper_sum) = (0i128, 0i128);
	let (mut certified, mut failed) = (true, false);
	for i in 0..12 {
		let at = 1760 + 16 * i;
		let lo = get(e, at) as i64;
		let hi = get(e, at + 8) as i64;
		if lo < -MAGNITUDE || hi > MAGNITUDE || lo > hi {
			bail!("invalid signed outward Q32 interval at {i}")
		}
		if i < 4 {
			lower_sum += i128::from(lo);
			upper_sum += i128::from(hi)
		}
		if i < 8 {
			certified &= lo >= 0;
			failed |= hi < 0
		} else {
			certified &= hi <= 0;
			failed |= lo > 0
		}
	}
	certified &= lower_sum > 0;
	failed |= upper_sum <= 0;
	Ok(if failed {
		Disposition::RiskFail
	} else if certified {
		Disposition::RiskPass
	} else {
		Disposition::RiskUnresolved
	})
}
fn expected_verify(
	before: &[u8; STATE_BYTES],
	event: &[u8; EVENT_BYTES],
	bindings: &[[u8; 32]; BINDINGS],
) -> Result<([u8; STATE_BYTES], Disposition)> {
	if before[..8] != STATE_MAGIC
		|| get(before, 8) != 1
		|| get(before, 16) != 3
		|| get(before, 88) != 2
		|| get(before, 24) == 0
		|| get(before, 24) == u64::MAX
		|| get(before, 32) == 0
		|| get(before, 32) != get(before, 72)
		|| get(before, 64) <= get(before, 32)
		|| get(before, 64) != get(before, 40)
		|| get(before, 80) != 0
		|| !zero(&before[96..128])
		|| zero(&before[896..928])
		|| !zero(&before[928..960])
		|| zero(&before[960..992])
		|| before[992..1024] != bindings[6][..]
	{
		bail!("full native before state is not a valid EDITED state")
	}
	if event[..8] != EVENT_MAGIC
		|| get(event, 8) != 1
		|| get(event, 16) != 4
		|| get(event, 64) != 2
		|| !zero(&event[72..88])
		|| !zero(&event[112..128])
		|| !zero(&event[2016..2048])
	{
		bail!("only the exact fixed-domain VERIFY event is supported")
	}
	for (e, s) in [
		(24, 16),
		(32, 24),
		(40, 32),
		(48, 48),
		(56, 56),
		(88, 64),
		(96, 40),
		(104, 72),
	] {
		if get(event, e) != get(before, s) {
			bail!("original event generation, sequence or phase differs")
		}
	}
	for (i, binding) in bindings.iter().enumerate() {
		let at = 128 + 32 * i;
		if zero(binding) || before[at..at + 32] != binding[..] || event[at..at + 32] != binding[..]
		{
			bail!("independently pinned immutable binding differs at {i}")
		}
	}
	if zero(&event[1952..1984])
		|| event[1952..1984] == event[1984..2016]
		|| event[1984..2016] != before[960..992]
	{
		bail!("original domain receipt chain differs")
	}
	let old_failed = controller_valid(&event[896..1696], bindings)?;
	let mut decision = risk(event)?;
	if old_failed {
		decision = Disposition::RiskFail
	}
	let mut out = *before;
	put(
		&mut out,
		16,
		decision
			.phase()
			.context("VERIFY disposition has no phase")?,
	);
	put(&mut out, 24, get(before, 24) + 1);
	put(
		&mut out,
		80,
		decision
			.verdict()
			.context("VERIFY disposition has no verdict")?,
	);
	out[896..928].copy_from_slice(&event[1504..1536]);
	out[928..960].copy_from_slice(&event[800..832]);
	out[960..992].copy_from_slice(&event[1952..1984]);
	Ok((out, decision))
}
impl PreparedVerify {
	pub(crate) fn from_operator_manifest(
		raw: &[u8],
		expected: &ExpectedGateReturn,
	) -> Result<Self> {
		if raw.len() > 32768 || sha(raw) != expected.event_manifest_sha256 {
			bail!("complete private VERIFY frame manifest differs")
		}
		let value = crate::mcp::rea_evidence::parse_unique_json(raw)?;
		let m: FrameManifest = serde_json::from_value(value)?;
		for d in [
			&expected.protocol_sha256,
			&expected.qualified_image_sha256,
			&expected.before_state_sha256,
			&expected.event_sha256,
			&expected.event_manifest_sha256,
			&expected.original_request_digest,
			&expected.controller_authority_sha256,
			&expected.ndu_authority_sha256,
			&m.owner_closure_sha256,
			&m.old_controller_sha256,
			&m.expected_after_sha256,
		] {
			digest(d)?
		}
		if m.schema != "hepta.wsp-verify-full-frame.v1"
			|| m.profile != PROFILE
			|| m.source_protocol_sha256 != SOURCE_PROTOCOL
			|| m.qualified_image_sha256 != IMAGE
			|| m.controller_image_sha256 != CONTROLLER_IMAGE
			|| m.ndu_image_sha256 != NDU_IMAGE
			|| m.source_protocol_sha256 != expected.protocol_sha256
			|| m.qualified_image_sha256 != expected.qualified_image_sha256
			|| m.original_request_digest != expected.original_request_digest
			|| m.controller_authority_sha256 != expected.controller_authority_sha256
			|| m.ndu_authority_sha256 != expected.ndu_authority_sha256
			|| m.owner_closure_sha256 == "0".repeat(64)
		{
			bail!("unsupported domain/profile or fixed qualified authority")
		}
		let before = exact_hex::<STATE_BYTES>(&m.before_hex)?;
		let event = exact_hex::<EVENT_BYTES>(&m.event_hex)?;
		if sha(&before) != expected.before_state_sha256
			|| sha(&event) != expected.event_sha256
			|| sha(&event[896..1696]) != m.old_controller_sha256
		{
			bail!("complete original native input identity differs")
		}
		let mut bindings = [[0u8; 32]; BINDINGS];
		for (dst, s) in bindings.iter_mut().zip(&m.bindings) {
			*dst = exact_hex::<32>(s)?
		}
		let (after, decision) = expected_verify(&before, &event, &bindings)?;
		if sha(&after) != m.expected_after_sha256 {
			bail!("independently pinned complete after state differs")
		}
		Ok(Self {
			#[cfg(target_os = "linux")]
			expected: expected.clone(),
			event,
			after,
			decision,
			owner_closure_sha256: m.owner_closure_sha256,
		})
	}
	pub(crate) fn owner_closure_sha256(&self) -> &str {
		&self.owner_closure_sha256
	}
	pub(crate) fn candidate_artifact_sha256(&self) -> String {
		self.event[416..448]
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect()
	}
	pub(crate) fn parent_artifact_sha256(&self) -> String {
		self.event[320..352]
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect()
	}
	#[cfg(target_os = "linux")]
	pub(crate) fn feature_pipeline_sha256(&self) -> String {
		self.event[672..704]
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect()
	}
	#[cfg(target_os = "linux")]
	pub(crate) fn numerical_profile_sha256(&self) -> String {
		self.event[704..736]
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect()
	}
	#[cfg(target_os = "linux")]
	pub(crate) fn expected_after_sha256(&self) -> String {
		sha(&self.after)
	}
	/// Exact reference bytes, not a native observation or permission.
	pub(crate) fn expected_after_bytes(&self) -> [u8; STATE_BYTES] {
		self.after
	}

	/// Pure diagnostic seam, including retained historical packets. It does
	/// not construct VerifiedDomainVerify, call HIA, or authorize an effect.
	pub(crate) fn inspect_retained_output(
		&self,
		status: u64,
		output: &[u8],
	) -> Result<RetainedByteAnalysis> {
		if output.len() != STATE_BYTES {
			bail!("complete original output extent required")
		}
		let semantics = if status == 1024 {
			if output != self.after.as_slice() {
				bail!("full native VERIFY output differs from the frozen event")
			}
			let text = |at| Some(get(output, at).to_string());
			Semantics {
				disposition: self.decision,
				native_phase: text(16),
				native_verdict: text(80),
				native_sequence: text(24),
				native_active_generation: text(32),
				native_high_water: text(40),
				native_candidate_generation: text(64),
				native_parent_generation: text(72),
				native_epoch: text(48),
				native_revocation: text(56),
				native_rollback_pending: self.decision.requires_artifact_rollback(),
			}
		} else {
			if output.iter().any(|b| *b != 0xa5) {
				bail!("refused call changed its distinct output buffer")
			}
			Semantics {
				disposition: Disposition::ProtocolRefused,
				native_phase: None,
				native_verdict: None,
				native_sequence: None,
				native_active_generation: None,
				native_high_water: None,
				native_candidate_generation: None,
				native_parent_generation: None,
				native_epoch: None,
				native_revocation: None,
				native_rollback_pending: true,
			}
		};
		semantics.validate_record(&status.to_string())?;
		Ok(RetainedByteAnalysis {
			full_u64_return: status.to_string(),
			returned_bytes_sha256: sha(output),
			semantics,
			fresh_native_terminal_observed: false,
			model_quality_claimed: false,
		})
	}
	/// Requires the genuine original Runtime observer. Metadata alone and
	/// synthetic fixture bytes cannot construct this fresh joined value.
	#[cfg(target_os = "linux")]
	pub(crate) fn join_original(
		self,
		observed: VerifiedGateReturn,
	) -> Result<VerifiedDomainVerify> {
		if !same_expected(observed.call_binding(), &self.expected) {
			bail!("original observation belongs to another request or frame authority")
		}
		let analysis =
			self.inspect_retained_output(observed.full_u64_return(), observed.returned_state())?;
		if analysis.returned_bytes_sha256 != observed.after_sha256() {
			bail!("original observed output commitment differs")
		}
		Ok(VerifiedDomainVerify {
			observed,
			semantics: analysis.semantics,
			owner_closure_sha256: self.owner_closure_sha256,
		})
	}
}
/// Fresh original-call identity + exact frame semantics; it is deliberately not
/// Deserialize/Clone and is not a scientific model-quality certificate.
#[cfg(target_os = "linux")]
pub(crate) struct VerifiedDomainVerify {
	observed: VerifiedGateReturn,
	semantics: Semantics,
	owner_closure_sha256: String,
}
#[cfg(target_os = "linux")]
impl VerifiedDomainVerify {
	pub(crate) fn job_id(&self) -> &str {
		self.observed.job_id()
	}
	pub(crate) fn full_u64_return(&self) -> u64 {
		self.observed.full_u64_return()
	}
	pub(crate) fn after_sha256(&self) -> &str {
		self.observed.after_sha256()
	}
	pub(crate) fn semantics(&self) -> &Semantics {
		&self.semantics
	}
	pub(crate) fn owner_closure_sha256(&self) -> &str {
		&self.owner_closure_sha256
	}
}
/// No qualified cross-format mapping is currently implemented by the actual
/// filesystem publisher. Keep this check before any verification intent.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn require_current_staging_bridge() -> Result<()> {
	bail!("UNSUPPORTED_F32_TO_FIT53_NATIVE_BRIDGE: qualified full F64 artifact mapping and owner closure required")
}

#[cfg(test)]
#[path = "native_domain_verify_tests.rs"]
mod tests;
