// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! SYNTHETIC frame semantics only. No native image, observer, process start,
//! NativeTerminalOutput or VerifiedGateReturn is constructed by these tests.
use super::*;
use serde_json::{json, Value};
struct Synthetic {
	before: [u8; 1024],
	event: [u8; 2048],
	bindings: [[u8; 32]; 24],
}
fn hex(b: &[u8]) -> String {
	b.iter().map(|v| format!("{v:02x}")).collect()
}
fn mark(s: &str) -> [u8; 32] {
	Sha256::digest(s.as_bytes()).into()
}
fn signed(e: &mut [u8], at: usize, v: i64) {
	e[at..at + 8].copy_from_slice(&v.to_le_bytes())
}
impl Synthetic {
	fn pass() -> Self {
		let mut bindings = [[0u8; 32]; 24];
		for (i, b) in bindings.iter_mut().enumerate() {
			*b = mark(&format!("synthetic-binding-{i}"))
		}
		let mut before = [0u8; 1024];
		before[..8].copy_from_slice(b"WSPDOM1\0");
		for (at, v) in [
			(8, 1),
			(16, 3),
			(24, 77),
			(32, 11),
			(40, 14),
			(48, 7),
			(56, 3),
			(64, 14),
			(72, 11),
			(80, 0),
			(88, 2),
		] {
			put(&mut before, at, v)
		}
		for (i, b) in bindings.iter().enumerate() {
			before[128 + 32 * i..160 + 32 * i].copy_from_slice(b)
		}
		before[896..928].copy_from_slice(&mark("synthetic-old-domain-controller"));
		before[960..992].copy_from_slice(&mark("synthetic-domain-receipt-before"));
		before[992..1024].copy_from_slice(&bindings[6]);
		let mut event = [0u8; 2048];
		event[..8].copy_from_slice(b"WSPDEV1\0");
		for (at, v) in [
			(8, 1),
			(16, 4),
			(24, 3),
			(32, 77),
			(40, 11),
			(48, 7),
			(56, 3),
			(64, 2),
			(88, 14),
			(96, 14),
			(104, 11),
		] {
			put(&mut event, at, v)
		}
		for (i, b) in bindings.iter().enumerate() {
			event[128 + 32 * i..160 + 32 * i].copy_from_slice(b)
		}
		event[896..904].copy_from_slice(b"WSPTXV1\0");
		for (at, v) in [(8, 1), (16, 6), (24, 8), (32, 7), (40, 0), (48, 1), (56, 0)] {
			put(&mut event, 896 + at, v)
		}
		for (i, b) in bindings.iter().enumerate().take(17) {
			event[960 + 32 * i..992 + 32 * i].copy_from_slice(b)
		}
		event[1504..1536].copy_from_slice(&mark("synthetic-controller-terminal-receipt"));
		for i in 0..3 {
			event[1536 + 32 * i..1568 + 32 * i]
				.copy_from_slice(&mark(&format!("synthetic-controller-gate-{i}")))
		}
		event[1664..1696].copy_from_slice(&mark("synthetic-edit-receipt"));
		event[1696..1704].copy_from_slice(b"WSPRSK1\0");
		for (i, v) in [1u64, 32, 4, 16, 64, 64, 64].iter().enumerate() {
			put(&mut event, 1704 + 8 * i, *v)
		}
		for i in 0..4 {
			signed(&mut event, 1760 + 16 * i, 1);
			signed(&mut event, 1768 + 16 * i, 1)
		}
		event[1952..1984].copy_from_slice(&mark("synthetic-domain-receipt-after"));
		event[1984..2016].copy_from_slice(&before[960..992]);
		Self {
			before,
			event,
			bindings,
		}
	}
	fn interval(&mut self, i: usize, lo: i64, hi: i64) {
		signed(&mut self.event, 1760 + 16 * i, lo);
		signed(&mut self.event, 1768 + 16 * i, hi)
	}
	fn old_fail(&mut self) {
		for (at, v) in [(16, 8), (32, 3), (40, 2), (56, 4)] {
			put(&mut self.event, 896 + at, v)
		}
		self.event[1600..1632].fill(0);
	}
	// Independent fixture declaration, not the function under test.
	fn after(&self, d: Disposition) -> [u8; 1024] {
		let mut out = self.before;
		let (phase, verdict) = match d {
			Disposition::RiskPass => (4, 1),
			Disposition::RiskFail => (6, 2),
			Disposition::RiskUnresolved => (6, 3),
			_ => panic!("not a transition"),
		};
		put(&mut out, 16, phase);
		put(&mut out, 24, get(&self.before, 24).wrapping_add(1));
		put(&mut out, 80, verdict);
		out[896..928].copy_from_slice(&self.event[1504..1536]);
		out[928..960].copy_from_slice(&self.bindings[21]);
		out[960..992].copy_from_slice(&self.event[1952..1984]);
		out
	}
	fn manifest(&self, d: Disposition) -> Value {
		json!({
			"schema":"hepta.wsp-verify-full-frame.v1","profile":PROFILE,"source_protocol_sha256":SOURCE_PROTOCOL,
			"qualified_image_sha256":IMAGE,"controller_image_sha256":CONTROLLER_IMAGE,"ndu_image_sha256":NDU_IMAGE,
			"original_request_digest":sha(b"synthetic-request-not-invoked"),"owner_closure_sha256":sha(b"synthetic-owner-not-qualified"),
			"controller_authority_sha256":sha(b"synthetic-controller"),"ndu_authority_sha256":sha(b"synthetic-ndu"),
			"bindings":self.bindings.iter().map(|b|hex(b)).collect::<Vec<_>>(),"before_hex":hex(&self.before),"event_hex":hex(&self.event),
			"old_controller_sha256":sha(&self.event[896..1696]),"expected_after_sha256":sha(&self.after(d))
		})
	}
	fn expected(&self, raw: &[u8]) -> ExpectedGateReturn {
		ExpectedGateReturn {
			protocol_sha256: SOURCE_PROTOCOL.into(),
			qualified_image_sha256: IMAGE.into(),
			before_state_sha256: sha(&self.before),
			event_sha256: sha(&self.event),
			event_manifest_sha256: sha(raw),
			original_request_digest: sha(b"synthetic-request-not-invoked"),
			controller_authority_sha256: sha(b"synthetic-controller"),
			ndu_authority_sha256: sha(b"synthetic-ndu"),
		}
	}
	fn prepare(&self, d: Disposition) -> Result<PreparedVerify> {
		let raw = serde_json::to_vec(&self.manifest(d)).unwrap();
		PreparedVerify::from_operator_manifest(&raw, &self.expected(&raw))
	}
}
fn analyze(f: &Synthetic, d: Disposition) -> RetainedByteAnalysis {
	let p = f.prepare(d).unwrap();
	let r = p.inspect_retained_output(1024, &f.after(d)).unwrap();
	assert_eq!(r.semantics.disposition, d);
	assert!(!r.fresh_native_terminal_observed);
	assert!(!r.model_quality_claimed);
	r
}

#[test]
fn synthetic_pass_keeps_parent_activation_and_native_counter_domain() {
	let f = Synthetic::pass();
	let p = f.prepare(Disposition::RiskPass).unwrap();
	let r = analyze(&f, Disposition::RiskPass);
	assert_eq!(r.semantics.native_phase.as_deref(), Some("4"));
	assert_eq!(r.semantics.native_verdict.as_deref(), Some("1"));
	assert_eq!(r.semantics.native_sequence.as_deref(), Some("78"));
	assert_eq!(r.semantics.native_active_generation.as_deref(), Some("11"));
	assert_eq!(
		r.semantics.native_candidate_generation.as_deref(),
		Some("14")
	);
	assert_eq!(r.semantics.native_high_water.as_deref(), Some("14"));
	assert_eq!(p.candidate_artifact_sha256(), hex(&f.bindings[9]));
	assert_eq!(p.parent_artifact_sha256(), hex(&f.bindings[6]));
	assert_ne!(
		p.candidate_artifact_sha256(),
		hex(&f.after(Disposition::RiskPass)[992..1024])
	);
	assert!(!r.semantics.native_rollback_pending);
}
#[test]
fn synthetic_risk_fail_and_unresolved_are_successful_1024_transitions_requiring_rollback() {
	let mut strict = Synthetic::pass();
	for i in 0..4 {
		strict.interval(i, 0, 0)
	}
	let mut primary = Synthetic::pass();
	primary.interval(0, -1, -1);
	let mut cvar = Synthetic::pass();
	cvar.interval(5, -2, -1);
	let mut es = Synthetic::pass();
	es.interval(9, 1, 2);
	for f in [strict, primary, cvar, es] {
		let r = analyze(&f, Disposition::RiskFail);
		assert_eq!(r.full_u64_return, "1024");
		assert_eq!(r.semantics.native_phase.as_deref(), Some("6"));
		assert_eq!(r.semantics.native_verdict.as_deref(), Some("2"));
		assert!(r.semantics.native_rollback_pending);
		r.semantics.validate_record("1024").unwrap();
		assert!(f.prepare(Disposition::RiskPass).is_err());
	}
	let mut primary = Synthetic::pass();
	for i in 0..4 {
		primary.interval(i, 0, 1)
	}
	let mut cvar = Synthetic::pass();
	cvar.interval(4, -1, 0);
	let mut es = Synthetic::pass();
	es.interval(8, 0, 1);
	for f in [primary, cvar, es] {
		let r = analyze(&f, Disposition::RiskUnresolved);
		assert_eq!(r.full_u64_return, "1024");
		assert_eq!(r.semantics.native_verdict.as_deref(), Some("3"));
		assert!(r.semantics.native_rollback_pending);
		assert!(f.prepare(Disposition::RiskPass).is_err());
	}
}
#[test]
fn synthetic_old_objective_failure_overrides_new_optimistic_intervals() {
	let mut f = Synthetic::pass();
	f.old_fail();
	analyze(&f, Disposition::RiskFail);
	assert!(f.prepare(Disposition::RiskPass).is_err());
	// The qualified phase-8 validator does not require this edit receipt.
	f.event[1664..1696].fill(0);
	analyze(&f, Disposition::RiskFail);
}
#[test]
fn synthetic_all24_input_bindings_and_every_output_byte_are_checked() {
	for i in 0..24 {
		let mut f = Synthetic::pass();
		f.event[128 + 32 * i] ^= 1;
		assert!(
			f.prepare(Disposition::RiskPass).is_err(),
			"event binding {i}"
		);
		let mut f = Synthetic::pass();
		f.before[128 + 32 * i] ^= 1;
		assert!(
			f.prepare(Disposition::RiskPass).is_err(),
			"before binding {i}"
		);
	}
	let f = Synthetic::pass();
	let p = f.prepare(Disposition::RiskPass).unwrap();
	let after = f.after(Disposition::RiskPass);
	for i in 0..1024 {
		let mut changed = after;
		changed[i] ^= 1;
		assert!(
			p.inspect_retained_output(1024, &changed).is_err(),
			"output byte {i}"
		);
	}
}
#[test]
fn synthetic_stale_counters_wrong_operation_and_reserved_words_refuse() {
	for (at, v) in [
		(16, 1),
		(16, 5),
		(24, 4),
		(32, 76),
		(40, 12),
		(48, 8),
		(56, 4),
		(64, 1),
		(88, 15),
		(96, 15),
		(104, 12),
		(72, 1),
		(112, 1),
		(2016, 1),
	] {
		let mut f = Synthetic::pass();
		put(&mut f.event, at, v);
		assert!(f.prepare(Disposition::RiskPass).is_err(), "event {at}");
	}
	for (at, v) in [
		(8, 2),
		(16, 2),
		(24, 0),
		(24, u64::MAX),
		(32, 0),
		(40, 15),
		(64, 11),
		(72, 10),
		(80, 1),
		(88, 1),
		(96, 1),
	] {
		let mut f = Synthetic::pass();
		put(&mut f.before, at, v);
		assert!(f.prepare(Disposition::RiskPass).is_err(), "before {at}");
	}
	let mut f = Synthetic::pass();
	f.before[992] ^= 1;
	assert!(f.prepare(Disposition::RiskPass).is_err());
}
#[test]
fn synthetic_full_controller_frame_rejects_partial_or_mismatched_history() {
	for (at, v) in [(8, 2), (16, 7), (24, 9), (32, 3), (40, 2), (48, 2), (56, 4)] {
		let mut f = Synthetic::pass();
		put(&mut f.event, 896 + at, v);
		assert!(f.prepare(Disposition::RiskPass).is_err(), "controller {at}");
	}
	for i in 0..17 {
		let mut f = Synthetic::pass();
		f.event[960 + 32 * i] ^= 1;
		assert!(
			f.prepare(Disposition::RiskPass).is_err(),
			"controller binding {i}"
		);
	}
	for at in [1504, 1536, 1568, 1600, 1664] {
		let mut f = Synthetic::pass();
		f.event[at..at + 32].fill(0);
		assert!(f.prepare(Disposition::RiskPass).is_err(), "receipt {at}");
	}
	let mut f = Synthetic::pass();
	f.event[1632] = 1;
	assert!(f.prepare(Disposition::RiskPass).is_err());
}

#[test]
fn synthetic_q32_boundaries_refuse_out_of_domain_integer_words() {
	let mut f = Synthetic::pass();
	for i in 0..4 {
		f.interval(i, MAGNITUDE, MAGNITUDE)
	}
	for i in 8..12 {
		f.interval(i, -MAGNITUDE, 0)
	}
	analyze(&f, Disposition::RiskPass);
	for (lo, hi) in [
		(-MAGNITUDE - 1, 0),
		(0, MAGNITUDE + 1),
		(1, 0),
		(i64::MIN, 0),
		(0, i64::MAX),
	] {
		let mut f = Synthetic::pass();
		f.interval(6, lo, hi);
		assert!(f.prepare(Disposition::RiskPass).is_err());
	}
	// This positive-NaN word is rejected as an out-of-range Q32 integer.
	// Other floating encodings can be valid integers: raw words have no F64 type.
	let mut f = Synthetic::pass();
	put(&mut f.event, 1760, 0x7ff8_0000_0000_0000);
	assert!(f.prepare(Disposition::RiskPass).is_err());
}
#[test]
fn synthetic_protocol_refusal_preserves_full_u64_and_untouched_distinct_output() {
	let f = Synthetic::pass();
	let p = f.prepare(Disposition::RiskPass).unwrap();
	let untouched = [0xa5u8; 1024];
	for status in [0, u64::MAX, 4u64 << 32, 0xffff_fff7] {
		let r = p.inspect_retained_output(status, &untouched).unwrap();
		assert_eq!(r.full_u64_return, status.to_string());
		assert_eq!(r.semantics.disposition, Disposition::ProtocolRefused);
		assert!(r.semantics.native_phase.is_none());
		assert!(r.semantics.native_rollback_pending);
		assert!(!r.fresh_native_terminal_observed);
		let mut changed = untouched;
		changed[999] = 0;
		assert!(p.inspect_retained_output(status, &changed).is_err());
	}
	assert!(p.inspect_retained_output(1024, &untouched).is_err());
	assert!(p.inspect_retained_output(1024, &untouched[..1023]).is_err());
}
#[test]
fn synthetic_private_manifest_requires_fixed_profile_image_and_unique_closed_fields() {
	let f = Synthetic::pass();
	for (key, value) in [
		("profile", "F32-safetensors"),
		("schema", "summary-pass"),
		(
			"source_protocol_sha256",
			"0000000000000000000000000000000000000000000000000000000000000000",
		),
		(
			"qualified_image_sha256",
			"0000000000000000000000000000000000000000000000000000000000000000",
		),
		(
			"controller_image_sha256",
			"0000000000000000000000000000000000000000000000000000000000000000",
		),
		(
			"ndu_image_sha256",
			"0000000000000000000000000000000000000000000000000000000000000000",
		),
		(
			"owner_closure_sha256",
			"0000000000000000000000000000000000000000000000000000000000000000",
		),
	] {
		let mut m = f.manifest(Disposition::RiskPass);
		m[key] = json!(value);
		let raw = serde_json::to_vec(&m).unwrap();
		assert!(
			PreparedVerify::from_operator_manifest(&raw, &f.expected(&raw)).is_err(),
			"{key}"
		);
	}
	let mut m = f.manifest(Disposition::RiskPass);
	m["passed"] = json!(true);
	let raw = serde_json::to_vec(&m).unwrap();
	assert!(PreparedVerify::from_operator_manifest(&raw, &f.expected(&raw)).is_err());
	let raw = serde_json::to_vec(&f.manifest(Disposition::RiskPass)).unwrap();
	let duplicate = [
		b"{\"profile\":\"fixed-fit53-renewal-f64\",".as_slice(),
		&raw[1..],
	]
	.concat();
	assert!(PreparedVerify::from_operator_manifest(&duplicate, &f.expected(&duplicate)).is_err());
}
#[test]
fn synthetic_receipt_chain_and_complete_input_hashes_bind_the_original_call() {
	let mut f = Synthetic::pass();
	f.event[1984] ^= 1;
	assert!(f.prepare(Disposition::RiskPass).is_err());
	let mut f = Synthetic::pass();
	let previous = f.before[960..992].to_vec();
	f.event[1952..1984].copy_from_slice(&previous);
	assert!(f.prepare(Disposition::RiskPass).is_err());
	let f = Synthetic::pass();
	let raw = serde_json::to_vec(&f.manifest(Disposition::RiskPass)).unwrap();
	for which in 0..4 {
		let mut e = f.expected(&raw);
		match which {
			0 => e.before_state_sha256 = sha(b"wrong-before"),
			1 => e.event_sha256 = sha(b"wrong-event"),
			2 => e.event_manifest_sha256 = sha(b"wrong-manifest"),
			_ => e.original_request_digest = sha(b"wrong-original"),
		}
		assert!(PreparedVerify::from_operator_manifest(&raw, &e).is_err());
	}
}
#[test]
fn synthetic_durable_metadata_does_not_equate_1024_with_risk_pass() {
	let f = Synthetic::pass();
	let pass = analyze(&f, Disposition::RiskPass).semantics;
	pass.validate_record("1024").unwrap();
	assert!(pass.validate_record("01024").is_err());
	let mut wrong = pass.clone();
	wrong.native_phase = Some("6".into());
	assert!(wrong.validate_record("1024").is_err());
	let mut wrong = pass.clone();
	wrong.disposition = Disposition::RiskFail;
	assert!(wrong.validate_record("1024").is_err());
	let mut f = Synthetic::pass();
	f.interval(5, -1, -1);
	let fail = analyze(&f, Disposition::RiskFail).semantics;
	fail.validate_record("1024").unwrap();
	assert!(fail.validate_record("4294967295").is_err());
	assert!(fail.disposition.requires_artifact_rollback());
}
#[test]
fn current_f32_native_bridge_refuses_without_invoking_an_observer() {
	assert!(require_current_staging_bridge()
		.unwrap_err()
		.to_string()
		.contains("UNSUPPORTED_F32_TO_FIT53_NATIVE_BRIDGE"));
}
