// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact arithmetic checking of supplied two-layer scalar upper bounds.
//!
//! This core does not establish that a supplied scalar bounds the model, its
//! quantized norm, or its floating-point execution. Source and byte digests bind
//! the request; external evidence is deliberately not treated as authority.
//! In particular every result keeps planning_hard_reject=false.

use anyhow::{anyhow, bail, Result};
use num_bigint::{BigInt, BigUint, Sign};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

pub(crate) const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
const MAX_CERTIFICATE_BYTES: usize = 512 * 1024;
const MAX_RESULT_BYTES: usize = 512 * 1024;
const MAX_DECIMAL_DIGITS: usize = 256;
const MAX_ROWS: usize = 32;
const SCHEMA: &str = "hepta.weight.two-layer-scalar-certificate.v1";
const SCOPE: &str = "frozen_train32_price_two_layer_cpu_f32_v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
	certificate_json: String,
	expected_certificate_sha256: String,
	expected_checker_source_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Certificate {
	schema: String,
	scope: String,
	/// Exact external evidence bytes, not read or authenticated by this checker.
	external_evidence_sha256: String,
	/// Digest of the caller's checkpoint/cache/profile/execution bindings.
	external_binding_record_sha256: String,
	witnesses: Vec<Witness>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RationalInput {
	numerator: String,
	denominator: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Witness {
	row_index_1based: u32,
	true_class: u8,
	competitor: u8,
	old_native_true_margin_upper: RationalInput,
	u_radius_upper: RationalInput,
	w_radius_upper: RationalInput,
	editable_w_norm_upper: RationalInput,
	u_true_norm_upper: RationalInput,
	u_competitor_norm_upper: RationalInput,
	phi_difference_norm_upper: RationalInput,
	old_true_logit_error_upper: RationalInput,
	old_comp_logit_error_upper: RationalInput,
	new_true_logit_error_upper: RationalInput,
	new_comp_logit_error_upper: RationalInput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rational {
	n: BigInt,
	d: BigUint,
}

fn gcd(mut a: BigUint, mut b: BigUint) -> BigUint {
	while b != BigUint::from(0_u8) {
		let remainder = &a % &b;
		a = b;
		b = remainder;
	}
	a
}

impl Rational {
	fn new(n: BigInt, d: BigUint) -> Self {
		debug_assert!(d != BigUint::from(0_u8));
		if n.sign() == Sign::NoSign {
			return Self { n, d: 1_u8.into() };
		}
		let common = gcd(n.magnitude().clone(), d.clone());
		Self {
			n: n / BigInt::from(common.clone()),
			d: d / common,
		}
	}

	fn add(&self, rhs: &Self) -> Self {
		let common = gcd(self.d.clone(), rhs.d.clone());
		let left = &rhs.d / &common;
		let right = &self.d / common;
		Self::new(
			&self.n * BigInt::from(left.clone()) + &rhs.n * BigInt::from(right),
			&self.d * left,
		)
	}

	fn mul(&self, rhs: &Self) -> Self {
		// Cross-cancel before multiplication to bound intermediate allocation.
		let left = gcd(self.n.magnitude().clone(), rhs.d.clone());
		let right = gcd(rhs.n.magnitude().clone(), self.d.clone());
		Self::new(
			(&self.n / BigInt::from(left.clone())) * (&rhs.n / BigInt::from(right.clone())),
			(&self.d / right) * (&rhs.d / left),
		)
	}

	fn encoded(&self) -> Value {
		json!({"numerator": self.n.to_str_radix(10), "denominator": self.d.to_str_radix(10)})
	}
}

fn decimal(text: &str, signed: bool) -> bool {
	let digits = if signed {
		text.strip_prefix('-').unwrap_or(text)
	} else {
		text
	};
	!digits.is_empty()
		&& digits.len() <= MAX_DECIMAL_DIGITS
		&& digits.bytes().all(|v| v.is_ascii_digit())
		&& (digits == "0" || !digits.starts_with('0'))
		&& text != "-0"
}

fn parse(input: &RationalInput, nonnegative: bool) -> Result<Rational> {
	if !decimal(&input.numerator, true)
		|| !decimal(&input.denominator, false)
		|| input.denominator == "0"
	{
		bail!("rationals require canonical decimal integers of at most 256 digits and a positive denominator");
	}
	let n = BigInt::parse_bytes(input.numerator.as_bytes(), 10)
		.ok_or_else(|| anyhow!("invalid rational numerator"))?;
	if nonnegative && n.sign() == Sign::Minus {
		bail!("norm radii and absolute error upper bounds must be nonnegative");
	}
	let d = BigUint::parse_bytes(input.denominator.as_bytes(), 10)
		.ok_or_else(|| anyhow!("invalid rational denominator"))?;
	Ok(Rational::new(n, d))
}

fn hash(data: &[u8]) -> String {
	Sha256::digest(data)
		.iter()
		.map(|v| format!("{v:02x}"))
		.collect()
}

fn valid_digest(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}

fn checker_source_hash() -> String {
	hash(include_bytes!("scalar_certificate.rs"))
}

fn evaluate(w: &Witness) -> Result<Value> {
	let margin = parse(&w.old_native_true_margin_upper, false)?;
	let ru = parse(&w.u_radius_upper, true)?;
	let rw = parse(&w.w_radius_upper, true)?;
	let editable_w = parse(&w.editable_w_norm_upper, true)?;
	let uy = parse(&w.u_true_norm_upper, true)?;
	let uk = parse(&w.u_competitor_norm_upper, true)?;
	let dphi = parse(&w.phi_difference_norm_upper, true)?;
	let mut error = Rational::new(0_u8.into(), 1_u8.into());
	for term in [
		&w.old_true_logit_error_upper,
		&w.old_comp_logit_error_upper,
		&w.new_true_logit_error_upper,
		&w.new_comp_logit_error_upper,
	] {
		error = error.add(&parse(term, true)?);
	}
	let direct = rw.mul(&dphi);
	let hidden_and_cross = Rational::new(2_u8.into(), 1_u8.into())
		.mul(&ru)
		.mul(&editable_w.add(&rw))
		.mul(&uy.add(&uk));
	let upper = margin.add(&direct).add(&hidden_and_cross).add(&error);
	let excluded = upper.n.sign() == Sign::Minus;
	Ok(json!({
		"row_index_1based": w.row_index_1based,
		"true_class": w.true_class, "competitor": w.competitor,
		"exact_upper": upper.encoded(),
		"exact_direct_head_upper": direct.encoded(),
		"exact_hidden_and_cross_upper": hidden_and_cross.encoded(),
		"exact_supplied_error_sum": error.encoded(),
		"upper_is_strictly_negative": excluded,
		"status": if excluded { "conditional_real_arithmetic_exclusion" } else { "indeterminate" },
		"planning_hard_reject": false,
	}))
}

pub(crate) fn verify_json(input: &str) -> Result<String> {
	let end = Instant::now() + Duration::from_secs(30);
	if input.len() > MAX_ENVELOPE_BYTES {
		bail!("certificate envelope exceeds its byte allowance");
	}
	let envelope: Envelope = serde_json::from_str(input)?;
	if envelope.certificate_json.is_empty()
		|| envelope.certificate_json.len() > MAX_CERTIFICATE_BYTES
		|| !valid_digest(&envelope.expected_certificate_sha256)
		|| !valid_digest(&envelope.expected_checker_source_sha256)
	{
		bail!("certificate byte allowance or digest syntax invalid");
	}
	let source_hash = checker_source_hash();
	if envelope.expected_checker_source_sha256 != source_hash {
		bail!("selected checker source differs from the declared digest");
	}
	if hash(envelope.certificate_json.as_bytes()) != envelope.expected_certificate_sha256 {
		bail!("certificate bytes differ from the declared digest");
	}
	let certificate: Certificate = serde_json::from_str(&envelope.certificate_json)?;
	if certificate.schema != SCHEMA || certificate.scope != SCOPE {
		bail!("unsupported two-layer scalar certificate schema or scope");
	}
	if !valid_digest(&certificate.external_evidence_sha256)
		|| !valid_digest(&certificate.external_binding_record_sha256)
		|| !(1..=MAX_ROWS).contains(&certificate.witnesses.len())
	{
		bail!("external evidence binding syntax or witness count invalid");
	}
	let mut identities = BTreeSet::new();
	let mut reports = Vec::with_capacity(certificate.witnesses.len());
	for witness in &certificate.witnesses {
		if Instant::now() >= end {
			bail!("scalar certificate exceeded its 30-second cooperative deadline");
		}
		if !(1..=32).contains(&witness.row_index_1based)
			|| !identities.insert(witness.row_index_1based)
			|| witness.true_class >= 7
			|| witness.competitor >= 7
			|| witness.true_class == witness.competitor
		{
			bail!("witness needs a unique TRAIN32 row and distinct seven-class actions");
		}
		reports.push(evaluate(witness)?);
	}
	let count = reports
		.iter()
		.filter(|r| r["upper_is_strictly_negative"] == true)
		.count();
	let result = json!({
		"schema": "hepta.weight.two-layer-scalar-check.v1", "scope": SCOPE,
		"certificate_sha256": envelope.expected_certificate_sha256,
		"checker_source_sha256": source_hash,
		"external_evidence_sha256": certificate.external_evidence_sha256,
		"external_binding_record_sha256": certificate.external_binding_record_sha256,
		"formula": "margin + Rw*dphi + 2*Ru*(wedit+Rw)*(uy+uk) + four_absolute_logit_errors",
		"scalar_arithmetic": "exact integer fractions; no floating point, tolerance, or padding",
		"rows_checked": reports.len(), "conditional_exclusions": count,
		"indeterminate_rows": reports.len() - count, "rows": reports,
		"binding_checks": {
			"certificate_bytes_verified": true, "checker_source_verified": true,
			"external_evidence_read_or_replayed": false,
			"checkpoint_cache_profile_or_forward_recomputed": false,
			"outward_scalar_extraction_verified": false,
			"stable_factor_domain_verified": false,
			"floating_point_envelope_verified": false,
		},
		"planning_hard_reject": false, "effect_authority": false,
		"production_admission": false, "unseen_task_value_guarantee": false,
		"interpretation": "A negative upper excludes the chosen pairwise margin only conditional on every supplied upper bound and its frozen execution domain being independently established. An indeterminate row does not prove a legal repair exists.",
	});
	let encoded = serde_json::to_string(&result)?;
	if encoded.len() > MAX_RESULT_BYTES {
		bail!("scalar certificate result exceeds its byte allowance");
	}
	Ok(encoded)
}

#[cfg(test)]
#[path = "scalar_certificate_tests.rs"]
mod tests;
