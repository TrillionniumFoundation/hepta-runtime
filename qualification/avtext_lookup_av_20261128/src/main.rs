// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Explicit-file, bounded qualification CLI for the isolated AVText profile.

mod av_evaluator;
mod av_profile;
mod digest;
mod evaluator;
mod math;
mod profile;

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Instant;

use digest::{hex, sha256};
use evaluator::{Counts, Fold, Forward, Graph};
use profile::{Result, PACKET_CAP};

fn read_pinned(path: &Path, expected: &str, cap: usize) -> Result<Vec<u8>> {
	if !path.is_absolute() || path.canonicalize().map_err(|e| e.to_string())? != path {
		return Err("input path must be absolute and canonical".to_string());
	}
	let before = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	if !before.file_type().is_file() || before.len() > cap as u64 {
		return Err("input regular-file/cap gate".to_string());
	}
	let mut file = OpenOptions::new()
		.read(true)
		.custom_flags(0o400000)
		.open(path)
		.map_err(|e| e.to_string())?;
	let opened = file.metadata().map_err(|e| e.to_string())?;
	let mut raw = Vec::new();
	Read::by_ref(&mut file)
		.take(cap as u64 + 1)
		.read_to_end(&mut raw)
		.map_err(|e| e.to_string())?;
	let after = file.metadata().map_err(|e| e.to_string())?;
	let path_after = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	let key = |m: &fs::Metadata| {
		(
			m.dev(),
			m.ino(),
			m.len(),
			m.mtime(),
			m.mtime_nsec(),
			m.ctime(),
			m.ctime_nsec(),
		)
	};
	if key(&before) != key(&opened)
		|| key(&opened) != key(&after)
		|| key(&after) != key(&path_after)
		|| raw.len() != before.len() as usize
		|| raw.len() > cap
		|| hex(&sha256(&raw)) != expected
	{
		return Err("input identity changed or SHA mismatch".to_string());
	}
	Ok(raw)
}

fn write_new(path: &Path, raw: &[u8]) -> Result<()> {
	let parent = path.parent().ok_or("output parent missing")?;
	if !path.is_absolute() || parent.canonicalize().map_err(|e| e.to_string())? != parent {
		return Err("output parent must be canonical".to_string());
	}
	let mut file = OpenOptions::new()
		.create_new(true)
		.write(true)
		.mode(0o600)
		.open(path)
		.map_err(|e| e.to_string())?;
	file.write_all(raw).map_err(|e| e.to_string())?;
	file.sync_all().map_err(|e| e.to_string())?;
	Ok(())
}

fn add_record(records: &mut Vec<(String, Vec<f32>)>, name: &str, values: &[f32]) {
	records.push((name.to_string(), values.to_vec()));
}

fn record_forward(records: &mut Vec<(String, Vec<f32>)>, name: &str, output: &Forward) {
	add_record(records, &format!("{name}/pre"), &output.pre);
	add_record(records, &format!("{name}/embedding"), &output.embedding);
	for (layer, values) in output.states.iter().enumerate() {
		add_record(records, &format!("{name}/layer{layer}_state"), values);
	}
	for (layer, values) in output.hidden.iter().enumerate() {
		add_record(records, &format!("{name}/layer{layer}_hidden"), values);
	}
	if !output.gelu_samples.is_empty() {
		add_record(records, "parent/gelu_samples", &output.gelu_samples);
	}
}

fn encode_records(records: &[(String, Vec<f32>)]) -> Result<Vec<u8>> {
	let mut raw = b"AVTEXTO1".to_vec();
	raw.extend_from_slice(&(records.len() as u32).to_le_bytes());
	for (name, values) in records {
		if name.len() > 255 || values.len() > 2_000_000 {
			return Err("output record bound".to_string());
		}
		raw.extend_from_slice(&(name.len() as u16).to_le_bytes());
		raw.extend_from_slice(name.as_bytes());
		raw.extend_from_slice(&(values.len() as u32).to_le_bytes());
		for value in values {
			raw.extend_from_slice(&value.to_le_bytes());
		}
	}
	if raw.len() > 12_000_000 {
		return Err("output byte cap".to_string());
	}
	Ok(raw)
}

fn bit_equal(a: &[f32], b: &[f32]) -> bool {
	a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.to_bits() == y.to_bits())
}

fn execute(packet_raw: &[u8], destination: &Path) -> Result<()> {
	let start = Instant::now();
	let packet = profile::decode(packet_raw)?;
	let before = packet.model.actual_word_digest();
	let mut counts = Counts::default();
	let mut records = Vec::new();
	let parent = evaluator::forward(
		&packet.model,
		&packet.tokens,
		Graph::OriginalActive,
		true,
		&mut counts,
	)?;
	record_forward(&mut records, "parent", &parent);
	let mut changes = Vec::new();
	for (name, mode) in [
		("reparameterized", Fold::Correct),
		("missing_bias", Fold::MissingBias),
		("wrong_flow_sign", Fold::WrongFlowSign),
	] {
		let (edited, changed) = evaluator::reparameterize(&packet.model, mode)?;
		let result = evaluator::forward(
			&edited,
			&packet.tokens,
			Graph::ConditionalZeroShiftPredictive,
			false,
			&mut counts,
		)?;
		record_forward(&mut records, name, &result);
		if name == "reparameterized" {
			for layer in 0..6 {
				for suffix in ["read.weight", "output.bias"] {
					let tensor = format!("mixer.{layer}.{suffix}");
					add_record(
						&mut records,
						&format!("reparameterized/{tensor}"),
						edited.tensor(&tensor)?,
					);
				}
			}
		}
		changes.push(format!(
			"{{\"arm\":\"{name}\",\"changed_words\":{changed},\"actual_words_sha256\":\"{}\"}}",
			edited.actual_word_digest()
		));
	}
	let restored = evaluator::forward(
		&packet.model,
		&packet.tokens,
		Graph::OriginalActive,
		false,
		&mut counts,
	)?;
	record_forward(&mut records, "restored", &restored);
	let after = packet.model.actual_word_digest();
	if before != after
		|| !bit_equal(&parent.pre, &restored.pre)
		|| !bit_equal(&parent.embedding, &restored.embedding)
	{
		return Err("same-process original graph/tensor re-evaluation changed".to_string());
	}
	let output = encode_records(&records)?;
	write_new(destination, &output)?;
	println!("{{\"schema\":\"hepta.avtext.rust.worker.v1\",\"status\":\"COMPLETED_NATIVE_FORWARD_FOR_EXTERNAL_COMPARISON\",\"packet_sha256\":\"{}\",\"output_sha256\":\"{}\",\"output_bytes\":{},\"parent_words_sha256\":\"{before}\",\"restored_words_sha256\":\"{after}\",\"restored_outputs_bit_equal\":true,\"variants\":[{}],\"counts\":{{\"forward_attempts\":{},\"forward_completed\":{},\"sequence_presentations\":{},\"linear_products\":{},\"layer_ticks\":{},\"group_updates\":{},\"gradient_steps\":0,\"model_fits\":0}},\"worker_wall_seconds\":{}}}",
		hex(&sha256(packet_raw)), hex(&sha256(&output)), output.len(), changes.join(","),
		counts.attempts, counts.completed, counts.sequences, counts.linear_products, counts.layer_ticks, counts.group_updates,
		start.elapsed().as_secs_f64());
	Ok(())
}

fn record_joint(
	records: &mut Vec<(String, Vec<f32>)>,
	name: &str,
	output: &av_evaluator::JointForward,
) {
	record_forward(records, name, &output.encoded);
	add_record(records, &format!("{name}/scores"), &output.scores);
	if !output.front.is_empty() {
		add_record(records, &format!("{name}/front"), &output.front);
		add_record(
			records,
			&format!("{name}/normalized_audio"),
			&output.normalized_audio,
		);
		add_record(
			records,
			&format!("{name}/normalized_pixels"),
			&output.normalized_pixels,
		);
	}
}

fn execute_av(packet_raw: &[u8], av_raw: &[u8], destination: &Path) -> Result<()> {
	let start = Instant::now();
	let packet = profile::decode(packet_raw)?;
	let input = av_profile::decode(av_raw)?;
	let before = packet.model.actual_word_digest();
	let mut counts = Counts::default();
	let mut records = Vec::new();
	let parent = av_evaluator::forward_joint(
		&packet.model,
		&input,
		&packet.tokens,
		Graph::OriginalActive,
		true,
		&mut counts,
	)?;
	record_joint(&mut records, "parent", &parent);
	let mut changes = Vec::new();
	for (name, mode) in [
		("reparameterized", Fold::Correct),
		("missing_bias", Fold::MissingBias),
		("wrong_flow_sign", Fold::WrongFlowSign),
	] {
		let (edited, changed) = evaluator::reparameterize(&packet.model, mode)?;
		let result = av_evaluator::forward_joint(
			&edited,
			&input,
			&packet.tokens,
			Graph::ConditionalZeroShiftPredictive,
			false,
			&mut counts,
		)?;
		record_joint(&mut records, name, &result);
		if name == "reparameterized" {
			for layer in 0..6 {
				for suffix in ["read.weight", "output.bias"] {
					let tensor = format!("mixer.{layer}.{suffix}");
					add_record(
						&mut records,
						&format!("reparameterized/{tensor}"),
						edited.tensor(&tensor)?,
					);
				}
			}
		}
		changes.push(format!(
			"{{\"arm\":\"{name}\",\"changed_words\":{changed},\"actual_words_sha256\":\"{}\"}}",
			edited.actual_word_digest()
		));
	}
	let restored = av_evaluator::forward_joint(
		&packet.model,
		&input,
		&packet.tokens,
		Graph::OriginalActive,
		false,
		&mut counts,
	)?;
	record_joint(&mut records, "restored", &restored);
	let after = packet.model.actual_word_digest();
	if before != after
		|| !bit_equal(&parent.encoded.pre, &restored.encoded.pre)
		|| !bit_equal(&parent.encoded.embedding, &restored.encoded.embedding)
		|| !bit_equal(&parent.scores, &restored.scores)
	{
		return Err("same-process original joint graph/tensor re-evaluation changed".to_string());
	}
	let mut output = encode_records(&records)?;
	output[..8].copy_from_slice(b"AVJOINO1");
	write_new(destination, &output)?;
	println!("{{\"schema\":\"hepta.avtext.rust.joint-worker.v1\",\"status\":\"COMPLETED_NATIVE_JOINT_FORWARD_FOR_EXTERNAL_COMPARISON\",\"packet_sha256\":\"{}\",\"av_input_sha256\":\"{}\",\"output_sha256\":\"{}\",\"output_bytes\":{},\"parent_words_sha256\":\"{before}\",\"restored_words_sha256\":\"{after}\",\"restored_outputs_and_scores_bit_equal\":true,\"variants\":[{}],\"counts\":{{\"forward_attempts\":{},\"forward_completed\":{},\"sequence_presentations\":{},\"av_sequence_presentations\":{},\"text_sequence_presentations\":{},\"linear_products\":{},\"joint_score_products\":{},\"layer_ticks\":{},\"group_updates\":{},\"gradient_steps\":0,\"model_fits\":0}},\"worker_wall_seconds\":{}}}", hex(&sha256(packet_raw)),hex(&sha256(av_raw)),hex(&sha256(&output)),output.len(),changes.join(","),counts.attempts,counts.completed,counts.sequences,counts.attempts*12,counts.attempts*72,counts.linear_products,counts.score_products,counts.layer_ticks,counts.group_updates,start.elapsed().as_secs_f64());
	Ok(())
}

fn run() -> Result<()> {
	let args = std::env::args().collect::<Vec<_>>();
	if args.len() == 7 && ["run-av", "validate-av"].contains(&args[1].as_str()) {
		let parent = read_pinned(Path::new(&args[2]), &args[3], PACKET_CAP)?;
		let inputs = read_pinned(Path::new(&args[4]), &args[5], av_profile::INPUT_BYTES)?;
		if args[1] == "validate-av" {
			profile::decode(&parent)?;
			av_profile::decode(&inputs)?;
			println!(
				"{{\"status\":\"PASS_CLOSED_PARENT_AND_AV_PROFILE_ONLY\",\"model_forwards\":0}}"
			);
			return Ok(());
		}
		return execute_av(&parent, &inputs, Path::new(&args[6]));
	}
	if args.len() == 3 && args[1] == "digest" {
		let path = Path::new(&args[2]);
		let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
		if !metadata.is_file() || metadata.len() > 4_000_000 {
			return Err("digest-only file cap".to_string());
		}
		let raw = fs::read(path).map_err(|e| e.to_string())?;
		if raw.len() > 4_000_000 {
			return Err("digest read cap".to_string());
		}
		println!("{}", hex(&sha256(&raw)));
		return Ok(());
	}
	if args.len() != 5 {
		return Err("usage: run|validate|math INPUT EXPECTED_SHA256 NEW_OUTPUT; run-av|validate-av PARENT PARENT_SHA AV AV_SHA NEW_OUTPUT".to_string());
	}
	let raw = read_pinned(
		Path::new(&args[2]),
		&args[3],
		if args[1] == "math" {
			400_000
		} else {
			PACKET_CAP
		},
	)?;
	match args[1].as_str() {
		"validate" => {
			let packet = profile::decode(&raw)?;
			println!("{{\"status\":\"PASS_PROFILE_ONLY\",\"parent_words_sha256\":\"{}\",\"model_forwards\":0}}", packet.model.actual_word_digest());
			Ok(())
		}
		"run" => execute(&raw, Path::new(&args[4])),
		"math" => {
			if !raw.len().is_multiple_of(4) {
				return Err("math input words".to_string());
			}
			let mut out = Vec::with_capacity(raw.len() * 4);
			for bytes in raw.chunks_exact(4) {
				let x = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
				if !x.is_finite() {
					return Err("math control finite input".to_string());
				}
				for value in [
					math::erff(x),
					math::gelu(x),
					math::tanhf(x),
					math::log1pf(0.3_f32 * math::tanhf(x)),
				] {
					out.extend_from_slice(&value.to_le_bytes());
				}
			}
			write_new(Path::new(&args[4]), &out)?;
			println!("{{\"status\":\"COMPLETED_MATH_ONLY\",\"rows\":{},\"model_forwards\":0,\"output_sha256\":\"{}\"}}",raw.len()/4,hex(&sha256(&out)));
			Ok(())
		}
		_ => Err("unknown closed command".to_string()),
	}
}

fn main() {
	if let Err(error) = run() {
		eprintln!("AVTEXT_QUALIFICATION_FAILED: {error}");
		std::process::exit(1);
	}
}
