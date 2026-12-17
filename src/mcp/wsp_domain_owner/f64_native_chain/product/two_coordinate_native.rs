// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Exact integer reference and original qualification binding for the Q60 HIA
//! admission. All model-derived words/thresholds remain private profile inputs.
use super::profile::{File, Profile};
use super::{artifact, packet, two_coordinate};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Qualification {
	pub protocol: File,
	pub constants: File,
	pub build_binding: File,
	pub core: File,
	pub image: File,
	pub result: File,
	pub complete: File,
	pub original_outer_terminal: File,
	pub original_job_id: String,
	pub original_request_digest: String,
}
pub(super) struct Prepared {
	pub protocol_sha256: String,
	pub image: artifact::Pin,
	pub input0: Vec<u8>,
	pub input1: Vec<u8>,
	pub output: Vec<u8>,
	pub qualification: artifact::Pin,
	pub original_terminal: artifact::Pin,
	pub original_job_id: String,
	pub original_request_digest: String,
	pub point: artifact::Pin,
}

/// Parse the original MCP text bytes, never its possibly lossy structured mirror.
/// This checks a retained carrier's internal identity/completion. Authentication
/// of its origin remains the admitted private operator's external obligation.
fn original_text(carrier: &Value) -> Result<Value> {
	if carrier["isError"].as_bool() != Some(false) {
		bail!("original MCP carrier is missing or reports an error");
	}
	let blocks = carrier["content"]
		.as_array()
		.context("original MCP content")?;
	if blocks.len() != 1 || blocks[0]["type"] != "text" {
		bail!("one original MCP JSON text block required");
	}
	let text = blocks[0]["text"]
		.as_str()
		.context("original MCP JSON text bytes")?;
	if text.is_empty() || text.len() > 524288 {
		bail!("bounded complete original MCP text");
	}
	crate::mcp::rea_evidence::parse_unique_json(text.as_bytes())
}
pub(super) fn original_terminal(
	outer: &Value,
	job_id: &str,
	request_digest: &str,
) -> Result<Value> {
	artifact::digest(request_digest)?;
	if job_id.is_empty()
		|| job_id.len() > 128
		|| !job_id
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b == b'-')
		|| outer["schema"] != "original-MCP-start-status-read-carrier-v1"
	{
		bail!("complete named original start/status/read carrier required");
	}
	let start = original_text(&outer["original_start"])?;
	let status = original_text(&outer["original_status"])?;
	let read = original_text(&outer["original_read"])?;
	if start["audit_recorded"].as_bool() != Some(true)
		|| start["job"]["id"] != job_id
		|| start["job"]["request_digest"] != request_digest
		|| start["job"]["launch_state"] != "launched"
		|| start["job"].get("launch_error") != Some(&Value::Null)
		|| start["launch"]["ok"].as_bool() != Some(true)
		|| start["local_record_pending"].as_bool() != Some(false)
		|| start["reused"].as_bool() != Some(false)
	{
		bail!("original successful first launch/job/request digest is not bound");
	}
	if status["job_id"] != job_id
		|| read["job_id"] != job_id
		|| status["audit_recorded"].as_bool() != Some(true)
		|| read["audit_recorded"].as_bool() != Some(true)
		|| status["state"] != "succeeded"
		|| status["exit_code"].as_i64() != Some(0)
		|| status["cancelled"].as_bool() != Some(false)
		|| status["timed_out"].as_bool() != Some(false)
		|| status["automatic_retry"].as_bool() != Some(false)
		|| status["output_complete"].as_bool() != Some(true)
		|| status["output_durable"].as_bool() != Some(true)
		|| status["terminal_publication_confirmed"].as_bool() != Some(true)
		|| status["terminal_publication_protocol"].as_u64() != Some(1)
	{
		bail!("original job is wrong, unsuccessful, cancelled, incomplete or not durable");
	}
	let mut stdout = Vec::new();
	for stream in ["stdout", "stderr"] {
		let row = &read[stream];
		let size = row["size"].as_u64().context("exact original stream size")?;
		if size > 65536
			|| row["offset"].as_u64() != Some(0)
			|| row["next_offset"].as_u64() != Some(size)
			|| row["eof"].as_bool() != Some(true)
			|| status["log_bytes"][stream]["seen"].as_u64() != Some(size)
			|| status["log_bytes"][stream]["stored"].as_u64() != Some(size)
			|| status["log_errors"].get(stream) != Some(&Value::Null)
			|| status["log_synced"][stream].as_bool() != Some(true)
			|| status["log_truncated"][stream].as_bool() != Some(false)
		{
			bail!("whole original output range/durability differs");
		}
		let bytes = artifact::unhex(
			row["bytes_hex"].as_str().context("original stream hex")?,
			usize::try_from(size)?,
		)?;
		if row["text"]
			.as_str()
			.context("original stream text")?
			.as_bytes()
			!= bytes
		{
			bail!("original output text and exact bytes differ");
		}
		if stream == "stderr" {
			if !bytes.is_empty() {
				bail!("closed successful original wrote stderr");
			}
		} else {
			stdout = bytes;
		}
	}
	if stdout.is_empty() {
		bail!("complete original terminal stdout missing");
	}
	crate::mcp::rea_evidence::parse_unique_json(&stdout)
}

fn get(raw: &[u8], index: usize) -> Result<u64> {
	let a: [u8; 8] = raw
		.get(index * 8..index * 8 + 8)
		.context("bounded whole word")?
		.try_into()?;
	Ok(u64::from_le_bytes(a))
}
pub(super) fn q60(word: u64) -> Result<i128> {
	let magnitude = word & !(1u64 << 63);
	if magnitude == 0 {
		return Ok(0);
	}
	if magnitude > 0x3ff0000000000000 {
		bail!("exact Q60 domain requires absolute value at most one");
	}
	let exponent = (magnitude >> 52) & 2047;
	if exponent == 0 {
		bail!("nonzero subnormal is not exact Q60");
	}
	let mantissa = (magnitude & ((1u64 << 52) - 1)) | (1u64 << 52);
	let value = if exponent >= 1015 {
		let shift = u32::try_from(exponent - 1015)?;
		mantissa
			.checked_shl(shift)
			.context("bounded exact Q60 left shift")?
	} else {
		let shift = u32::try_from(1015 - exponent)?;
		if shift > 52 || (mantissa & ((1u64 << shift) - 1)) != 0 {
			bail!("Q60 conversion cannot discard nonzero fractional bits");
		}
		mantissa >> shift
	};
	let signed = i128::from(value);
	Ok(if word >> 63 == 1 { -signed } else { signed })
}
fn words(values: &[u64]) -> Vec<u8> {
	values.iter().flat_map(|x| x.to_le_bytes()).collect()
}
fn limbs(value: i128) -> [u64; 2] {
	let bits = value as u128;
	[bits as u64, (bits >> 64) as u64]
}
fn pin(v: &Value, expected: &artifact::Pin) -> Result<()> {
	let actual: artifact::Pin = serde_json::from_value(v.clone())?;
	if actual != *expected {
		bail!("whole original qualification pin differs");
	}
	Ok(())
}
fn constant(c: &Value, name: &str) -> Result<u64> {
	artifact::decimal(
		c["constants"][name]
			.as_str()
			.context("private exact constant")?,
	)
}
pub(super) fn expected(pair: &artifact::Pair, c: &Value) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
	if c["schema"] != "wsp-two-coordinate-q60-exact-constants.v1" || pair.changed != [113, 146] {
		bail!("explicit exact two-coordinate context required");
	}
	let old_w = get(&pair.parent.payload, 113)?;
	let old_b = get(&pair.parent.payload, 146)?;
	let new_w = get(&pair.candidate.payload, 113)?;
	let new_b = get(&pair.candidate.payload, 146)?;
	if old_w != constant(c, "OLD_W_WORD")?
		|| old_b != constant(c, "OLD_B_WORD")?
		|| constant(c, "Q60_ONE")? != 1u64 << 60
		|| constant(c, "Q120_ONE_HIGH")? != 1u64 << 56
		|| constant(c, "HEAD_BYTES")? != 1568
		|| constant(c, "CONTEXT_MAGIC")? != u64::from_le_bytes(*b"WSPQ60V1")
		|| constant(c, "RECEIPT_MAGIC")? != u64::from_le_bytes(*b"WSPQ60OK")
	{
		bail!("private qualified anchor or symbolic ABI constants differ");
	}
	let hi = constant(c, "H_I_WORD")?;
	let ho = constant(c, "H_O_WORD")?;
	let dw = q60(new_w)?
		.checked_sub(q60(old_w)?)
		.context("exact delta")?;
	let db = q60(new_b)?
		.checked_sub(q60(old_b)?)
		.context("exact delta")?;
	let d = |h: u64| -> Result<i128> {
		q60(h)?
			.checked_mul(dw)
			.and_then(|x| db.checked_mul(1i128 << 60).and_then(|y| x.checked_add(y)))
			.and_then(i128::checked_neg)
			.context("bounded exact signed Q120 margin")
	};
	let di = d(hi)?;
	let do_ = d(ho)?;
	let norm = dw
		.checked_mul(dw)
		.and_then(|x| db.checked_mul(db).and_then(|y| x.checked_add(y)))
		.context("bounded exact Q120 norm")?;
	let ilo = constant(c, "TAU_I_LOW")?;
	let ihi = constant(c, "TAU_I_HIGH")?;
	let olo = constant(c, "TAU_O_LOW")?;
	let ohi = constant(c, "TAU_O_HIGH")?;
	let threshold = |name: &str, lo: u64, high: u64| -> Result<i128> {
		let e = c["thresholds_exact"][name]["denominator_power_of_two"]
			.as_u64()
			.context("dyadic threshold exponent")?;
		if e > 120 {
			bail!("threshold cannot be represented exactly in Q120");
		}
		let n: u128 = c["thresholds_exact"][name]["numerator"]
			.as_str()
			.context("exact threshold numerator")?
			.parse()?;
		let bits = n
			.checked_shl(u32::try_from(120 - e)?)
			.context("exact threshold shift")?;
		if bits >> u32::try_from(120 - e)? != n
			|| bits >= 1u128 << 127
			|| bits != u128::from(lo) + (u128::from(high) << 64)
		{
			bail!("complete private rational threshold differs");
		}
		Ok(bits as i128)
	};
	let ti = threshold("I", ilo, ihi)?;
	let to = threshold("O", olo, ohi)?;
	if norm > 1i128 << 120 || !(di < ti && do_ > to) || (dw == 0 && db == 0) {
		bail!("fixed Q60 local admission fails before any model transaction");
	}
	let input1 = words(&[
		constant(c, "CONTEXT_MAGIC")?,
		1,
		196,
		113,
		146,
		15,
		hi,
		ho,
		ilo,
		ihi,
		olo,
		ohi,
		0,
		1u64 << 56,
		0,
		0,
	]);
	let mut input0 = pair.parent.payload.clone();
	input0.extend(&pair.candidate.payload);
	let mut receipt = vec![
		constant(c, "RECEIPT_MAGIC")?,
		1,
		2,
		1,
		old_w,
		new_w,
		old_b,
		new_b,
		i64::try_from(dw)? as u64,
		i64::try_from(db)? as u64,
	];
	receipt.extend(limbs(di));
	receipt.extend(limbs(do_));
	receipt.extend(limbs(norm));
	receipt.extend([
		ilo, ihi, olo, ohi, hi, ho, 15, 113, 146, 196, 60, 7, 1, 1, 0, 0,
	]);
	let output = words(&receipt);
	if input0.len() != 3136 || input1.len() != 128 || output.len() != 256 {
		bail!("exact native frame extents");
	}
	Ok((input0, input1, output))
}
pub(super) async fn prepare(
	q: &Qualification,
	arm: &str,
	pair: &artifact::Pair,
	profile: &Profile,
) -> Result<Prepared> {
	let protocol_raw = two_coordinate::read_private(&q.protocol, 65536, profile).await?;
	let protocol = crate::mcp::rea_evidence::parse_unique_json(&protocol_raw)?;
	let constants_raw = two_coordinate::read_private(&q.constants, 65536, profile).await?;
	let constants = crate::mcp::rea_evidence::parse_unique_json(&constants_raw)?;
	pin(
		&protocol["source_files"]["constants.private.json"],
		&q.constants.pin,
	)?;
	if protocol["schema"] != "wsp-hia-two-coordinate-q60-native-admission.v1"
		|| protocol["source_files"]["candidate_admission.pseudo"]["sha256"]
			!= "95b947d8cb40fec8570053ae9fc66fd77855153883a2010aad22230eb7686cfc"
		|| protocol["source_files"]["qualify.py"]["sha256"]
			!= "bd1f2a7cc1b811c543300a1835ad41deb12a6e834875e72bb9875d9c32af678f"
		|| protocol["source_files"]["build.py"]["sha256"]
			!= "9bfd8a4ac40cc6f018b1f7dec44829567806867766a9c026009688cee4d09162"
		|| protocol["runtime"]["python_image"]["sha256"] != profile.python_image_sha256
	{
		bail!("fixed original qualified source/runtime closure differs");
	}
	let binding = crate::mcp::rea_evidence::parse_unique_json(
		&two_coordinate::read_private(&q.build_binding, 65536, profile).await?,
	)?;
	if binding["entry"] != "wspq60_f17"
		|| binding["qualification_entry"] != "wspq60_f18"
		|| binding["native_calls"].as_u64() != Some(0)
		|| binding["protocol_sha256"] != q.protocol.pin.sha256
	{
		bail!("exact original build binding differs");
	}
	pin(&binding["image"], &q.image.pin)?;
	pin(&binding["source"], &q.core.pin)?;
	two_coordinate::read_private(&q.image, 4 * 1048576, profile).await?;
	two_coordinate::read_private(&q.core, 1048576, profile).await?;
	let result = crate::mcp::rea_evidence::parse_unique_json(
		&two_coordinate::read_private(&q.result, 262144, profile).await?,
	)?;
	let complete = crate::mcp::rea_evidence::parse_unique_json(
		&two_coordinate::read_private(&q.complete, 65536, profile).await?,
	)?;
	let terminal = crate::mcp::rea_evidence::parse_unique_json(
		&two_coordinate::read_private(&q.original_outer_terminal, 1048576, profile).await?,
	)?;
	let stdout = original_terminal(&terminal, &q.original_job_id, &q.original_request_digest)?;
	if stdout["complete"].as_bool() != Some(true)
		|| stdout["native_attempts"].as_u64() != Some(98)
		|| stdout["native_returns"].as_u64() != Some(98)
	{
		bail!("original complete qualification stdout differs");
	}
	pin(&stdout["result"], &q.result.pin)?;
	if result["schema"] != "wsp-q60-native-qualification-result.v1"
		|| result["status"] != "PASS_96_SYNTHETIC_AND_2_FIXED_SAVED_ENDPOINTS"
		|| result["complete"].as_bool() != Some(true)
		|| complete["complete"].as_bool() != Some(true)
		|| result["native_attempts"].as_u64() != Some(98)
		|| result["native_returns"].as_u64() != Some(98)
		|| complete["native_attempts"].as_u64() != Some(98)
		|| complete["native_returns"].as_u64() != Some(98)
		|| result["synthetic_controls"].as_u64() != Some(96)
		|| result["fixed_saved_endpoint_calls"].as_u64() != Some(2)
		|| result["model_calls"].as_u64() != Some(0)
		|| result["global_quality_gate_calls"].as_u64() != Some(0)
		|| result["build_binding_sha256"] != q.build_binding.pin.sha256
		|| result["protocol_sha256"] != q.protocol.pin.sha256
		|| result["production_adoption"].as_bool() != Some(false)
	{
		bail!("no completed original 98-call qualification for this exact image");
	}
	pin(&complete["result"], &q.result.pin)?;
	pin(&result["image"], &q.image.pin)?;
	let checks = result["checks"]
		.as_array()
		.context("complete original98 checks")?;
	if checks.len() != 98 {
		bail!("all98 original checks required");
	}
	let mut names = BTreeSet::new();
	for (i, row) in checks.iter().enumerate() {
		let name = row["label"]
			.as_str()
			.context("named original finite check")?;
		if !names.insert(name)
			|| row["ordinal"].as_u64() != Some((i + 1) as u64)
			|| row["full_u64_status"].as_u64().is_none()
			|| row["full_u64_status"] != row["expected_status"]
			|| row["input_allocations_unchanged"] != serde_json::json!([true, true])
		{
			bail!("original finite native qualification is incomplete or contains a failure");
		}
		let output_hex = row["output_hex"]
			.as_str()
			.context("whole original native return bytes")?;
		if output_hex.len() > 8192 || !output_hex.len().is_multiple_of(2) {
			bail!("bounded original return bytes");
		}
		let bytes = artifact::unhex(output_hex, output_hex.len() / 2)?;
		pin(&row["output"], &artifact::Pin::of(&bytes))?;
		pin(&row["expected_output"], &artifact::Pin::of(&bytes))?;
	}
	let (input0, input1, output) = expected(pair, &constants)?;
	let custody = result["endpoint_custody"]
		.as_array()
		.context("two saved original endpoints")?;
	if custody.len() != 2 || custody[0]["arm"] != "direct" || custody[1]["arm"] != "gradient" {
		bail!("two frozen endpoint identities");
	}
	let endpoint = custody
		.iter()
		.find(|v| v["arm"] == arm)
		.context("named saved actual endpoint")?;
	pin(&endpoint["gzip"], &pair.candidate.pins.artifact)?;
	pin(&endpoint["canonical"], &pair.candidate.pins.canonical)?;
	pin(
		&endpoint["reversed_parent_canonical"],
		&pair.parent.pins.canonical,
	)?;
	pin(&endpoint["frame"], &artifact::Pin::of(&input0))?;
	pin(
		&endpoint["native_expected_receipt"],
		&artifact::Pin::of(&output),
	)?;
	let name = format!("actual_saved_{arm}");
	let row = checks
		.iter()
		.find(|v| v["label"] == name)
		.context("observed saved-endpoint native call")?;
	if row["full_u64_status"].as_u64() != Some(256)
		|| artifact::unhex(
			row["output_hex"]
				.as_str()
				.context("original full native receipt")?,
			256,
		)? != output
	{
		bail!("qualified saved endpoint receipt differs from this actual model");
	}
	Ok(Prepared {
		protocol_sha256: q.protocol.pin.sha256.clone(),
		image: q.image.pin.clone(),
		input0,
		input1,
		output,
		qualification: q.result.pin.clone(),
		original_terminal: q.original_outer_terminal.pin.clone(),
		original_job_id: q.original_job_id.clone(),
		original_request_digest: q.original_request_digest.clone(),
		point: serde_json::from_value(endpoint["point"].clone())?,
	})
}
impl Prepared {
	pub(super) fn expected(&self, spec_sha256: String) -> packet::LocalExpected {
		packet::LocalExpected {
			image_sha256: self.image.sha256.clone(),
			protocol_sha256: self.protocol_sha256.clone(),
			spec_sha256,
			input0: self.input0.clone(),
			input1: self.input1.clone(),
			target: self.output.clone(),
		}
	}
}
