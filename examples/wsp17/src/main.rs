// Copyright 2026 Muvon Un Limited
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Offline, no-authority preview of six-tensor F32 adapter programs.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
compile_error!("wsp17 requires Linux x86_64 GNU");

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
	collections::BTreeSet,
	io::{self, Read},
	panic::{catch_unwind, AssertUnwindSafe},
};

#[cfg(test)]
#[path = "main_tests.rs"]
mod main_tests;
mod mcp;
mod scores;

type Logits = [f64; 7];
const NAMES: [&str; 6] = [
	"model.act_head.2.A",
	"model.act_head.2.B",
	"model.scorer.1.A",
	"model.scorer.1.B",
	"model.scorer.3.A",
	"model.scorer.3.B",
];
const ENDS: [usize; 6] = [64, 66, 1602, 1610, 2378, 2379];
const OFFSET: usize = 472;
const LENGTH: usize = 9988;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const HEADER:&[u8]=br#"{"model.act_head.2.A":{"dtype":"F32","shape":[1,64],"data_offsets":[0,256]},"model.act_head.2.B":{"dtype":"F32","shape":[2,1],"data_offsets":[256,264]},"model.scorer.1.A":{"dtype":"F32","shape":[2,768],"data_offsets":[264,6408]},"model.scorer.1.B":{"dtype":"F32","shape":[4,2],"data_offsets":[6408,6440]},"model.scorer.3.A":{"dtype":"F32","shape":[1,768],"data_offsets":[6440,9512]},"model.scorer.3.B":{"dtype":"F32","shape":[1,1],"data_offsets":[9512,9516]}}     "#;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
	key: i64,
	day: i64,
	y: i64,
	z_base: Logits,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arm {
	candidate: String,
	candidate_sha256: String,
	replay_sha256: String,
	z_candidate: Vec<Logits>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	version: String,
	source: String,
	source_sha256: String,
	allowed_tensors: Vec<String>,
	max_words: usize,
	rows: Vec<Row>,
	arms: Vec<Arm>,
}

fn digest(b: &[u8]) -> String {
	Sha256::digest(b)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn decode(hex: &str, sha: &str) -> Result<Vec<u8>> {
	ensure!(hex.len() == 2 * LENGTH && hex.is_ascii(), "image size");
	let image = hex
		.as_bytes()
		.chunks_exact(2)
		.map(|b| -> Result<u8> { Ok(u8::from_str_radix(std::str::from_utf8(b)?, 16)?) })
		.collect::<Result<Vec<_>>>()?;
	ensure!(digest(&image) == sha, "checkpoint digest");
	// This ABI admits exactly one safetensors layout, including padding.
	ensure!(
		image[..8] == 464u64.to_le_bytes() && &image[8..OFFSET] == HEADER,
		"unsupported safetensors layout"
	);
	for word in image[OFFSET..].chunks_exact(4) {
		ensure!(
			f32::from_le_bytes(word.try_into()?).is_finite(),
			"nonfinite weight"
		);
	}
	Ok(image)
}

fn check_panel(source: &[u8], candidate: &[u8], rows: &[Row], arm: &Arm) -> Result<()> {
	ensure!(arm.z_candidate.len() == rows.len(), "row count");
	let mut h = Sha256::new();
	h.update(b"wsp17/panel/v1\0");
	h.update(source);
	h.update(candidate);
	for (r, z) in rows.iter().zip(&arm.z_candidate) {
		for n in [r.key, r.day, r.y] {
			h.update(n.to_le_bytes());
		}
		for x in r.z_base.iter().chain(z) {
			ensure!(x.is_finite() && x.abs() <= 4096.0, "logit bound");
			h.update(x.to_le_bytes());
		}
	}
	ensure!(
		h.finalize()
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect::<String>()
			== arm.replay_sha256,
		"paired observations changed"
	);
	Ok(())
}

fn tape(
	src: &[u8],
	dst: &[u8],
	allowed: &[String],
	budget: usize,
) -> Result<(Vec<u8>, [usize; 6])> {
	let mut counts = [0; 6];
	let mut plan = Vec::new();
	for (j, (a, b)) in src[OFFSET..]
		.chunks_exact(4)
		.zip(dst[OFFSET..].chunks_exact(4))
		.enumerate()
	{
		if a != b {
			let t = ENDS.partition_point(|&n| n <= j);
			ensure!(allowed.iter().any(|k| k == NAMES[t]), "locked tensor");
			plan.extend_from_slice(&(j as u32).to_le_bytes());
			plan.extend_from_slice(a);
			plan.extend_from_slice(b);
			counts[t] += 1;
		}
	}
	ensure!(
		!plan.is_empty() && plan.len() / 12 <= budget,
		"word budget or empty edit"
	);
	Ok((plan, counts))
}

unsafe extern "C" {
	fn w17_exchange(image: *mut u8, size: u64, tape: *const u8, bytes: u64, reverse: i64) -> u64;
}

fn exchange(body: &mut [u8], tape: &[u8], reverse: bool) -> u64 {
	// SAFETY: disjoint borrowed byte slices stay live for this synchronous call.
	unsafe {
		w17_exchange(
			body.as_mut_ptr(),
			body.len() as u64,
			tape.as_ptr(),
			tape.len() as u64,
			i64::from(reverse),
		)
	}
}

fn transaction<T>(
	src: &[u8],
	dst: &[u8],
	plan: &[u8],
	evaluate: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<(T, String)> {
	let mut scratch = src.to_vec();
	ensure!(
		exchange(&mut scratch[OFFSET..], plan, false) == 0,
		"invalid edit"
	);
	let outcome = catch_unwind(AssertUnwindSafe(|| {
		ensure!(scratch == dst, "forward readback");
		evaluate(&scratch)
	}));
	// Nothing is published, even if a native inverse were to fail.
	ensure!(
		exchange(&mut scratch[OFFSET..], plan, true) == 0 && scratch == src,
		"inverse mismatch, scratch discarded"
	);
	let value = outcome.map_err(|_| anyhow::anyhow!("evaluator panic, inverse verified"))?;
	Ok((
		value.context("evaluation rejected, inverse verified")?,
		digest(&scratch),
	))
}

fn validate(q: &Request) -> Result<Vec<u8>> {
	ensure!(q.version == "wsp17.preview.v1", "version");
	ensure!(
		(1..=2379).contains(&q.max_words) && (1..=16).contains(&q.arms.len()),
		"limits"
	);
	let locked = q.allowed_tensors.iter().collect::<BTreeSet<_>>();
	ensure!(
		!locked.is_empty()
			&& locked.len() == q.allowed_tensors.len()
			&& locked.iter().all(|s| NAMES.contains(&s.as_str())),
		"tensor scope"
	);
	ensure!(
		(2..=4096).contains(&q.rows.len())
			&& q.rows
				.iter()
				.all(|r| r.key >= 0 && r.day >= 0 && (-1..=6).contains(&r.y))
			&& q.rows
				.windows(2)
				.all(|v| v[0].key < v[1].key && v[0].day <= v[1].day),
		"invalid ordering or label"
	);
	decode(&q.source, &q.source_sha256)
}

fn execute(q: &Request) -> Result<Value> {
	select(q, |_| true)
}

fn select(q: &Request, include: impl Fn(&Arm) -> bool) -> Result<Value> {
	let source = validate(q)?;
	let mut seen = BTreeSet::new();
	let mut reports = Vec::new();
	let mut best: Option<(i64, i64, usize, &str)> = None;
	for arm in q.arms.iter().filter(|a| include(a)) {
		ensure!(seen.insert(&arm.candidate_sha256), "duplicate candidate");
		let target = decode(&arm.candidate, &arm.candidate_sha256)?;
		let (plan, counts) = tape(&source, &target, &q.allowed_tensors, q.max_words)?;
		let (result, restored) = transaction(&source, &target, &plan, |edited| {
			check_panel(&source, edited, &q.rows, arm)?;
			scores::assess(&q.rows, &arm.z_candidate)
		})?;
		let words = plan.len() / 12;
		let (v, n) = result.worst;
		if result.flags == 0
			&& best.is_none_or(|(b, m, edits, sha)| {
				v * m > b * n
					|| (v * m == b * n && (words, arm.candidate_sha256.as_str()) < (edits, sha))
			}) {
			best = Some((v, n, words, &arm.candidate_sha256));
		}
		reports.push(
			json!({"candidate":arm.candidate_sha256,"replay":arm.replay_sha256,"tape_sha256":digest(&plan),
            "changed_words":words,"counts":counts,"restored":restored,"reject_mask":result.flags,
            "worst_completed_primary":[v,n],"details":result.details}),
		);
	}
	Ok(
		json!({"version":"wsp17.receipt.v1","source":q.source_sha256,"tensor_order":NAMES,
        "metric_order":["within_day_label_contrast","negative_nll","negative_brier"],
        "scale":1_000_000,"reports":reports,"offline_pick":best.map(|x|x.3),
        "model_forward_recomputed":false,"live_writes":0,"deployment_authorized":false}),
	)
}

fn main() -> Result<()> {
	let args = std::env::args().skip(1).collect::<Vec<_>>();
	if !args.is_empty() {
		ensure!(
			args.len() == 3 && args[0] == "--mcp",
			"usage: wsp17 [--mcp BUNDLE_SHA256 FD]"
		);
		return mcp::serve(&args[1], args[2].parse()?);
	}
	let mut input = Vec::new();
	io::stdin()
		.lock()
		.take(MAX_BYTES + 1)
		.read_to_end(&mut input)?;
	ensure!(input.len() as u64 <= MAX_BYTES, "request size");
	let req: Request = serde_json::from_slice(&input)?;
	println!("{}", serde_json::to_string(&execute(&req)?)?);
	Ok(())
}
