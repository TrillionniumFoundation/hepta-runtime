// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One-shot read-only parent/candidate scorer3 suffix; external parity gate required.

use hepta_laya_scorer3_split_research::{
	digest::{hex, sha256},
	evaluator::{self, CohortOutput, Counts, Head},
	file_io, profile, source_identity, Result,
};
use std::path::Path;
use std::time::Instant;

fn cohort(head: &Head, packet: &profile::Packet, counts: &mut Counts) -> Result<CohortOutput> {
	let mut output = CohortOutput::default();
	for index in 0..profile::ROWS {
		let x_start = index * profile::OPTIONS * profile::WIDTH;
		let mask_start = index * profile::OPTIONS;
		output.append(evaluator::row(
			head,
			&packet.activations[x_start..x_start + profile::OPTIONS * profile::WIDTH],
			&packet.mask[mask_start..mask_start + profile::OPTIONS],
			counts,
		)?);
	}
	Ok(output)
}

fn output_bytes(parent: &CohortOutput, candidate: &CohortOutput) -> Result<Vec<u8>> {
	let mut raw = b"LAYAS3O1".to_vec();
	for value in [1_u32, profile::ROWS as u32, profile::OPTIONS as u32, 10] {
		raw.extend_from_slice(&value.to_le_bytes());
	}
	for phase in [parent, candidate] {
		for values in [
			&phase.base,
			&phase.inner,
			&phase.adapter,
			&phase.unmasked,
			&phase.logits,
		] {
			if values.len() != profile::ROWS * profile::OPTIONS
				|| values.iter().any(|v| !v.is_finite())
			{
				return Err("complete finite output stages required".into());
			}
			for value in values {
				raw.extend_from_slice(&value.to_le_bytes());
			}
		}
	}
	if raw.len() != 24 + 10 * profile::ROWS * profile::OPTIONS * 4 {
		return Err("fixed output extent".into());
	}
	Ok(raw)
}

fn execute(
	packet: &profile::Packet,
	input_sha: &str,
	source_sha: &str,
	executable_sha: &str,
	destination: &Path,
) -> Result<()> {
	let began = Instant::now();
	let mut counts = Counts::default();
	let mut phases_started = 0;
	let mut phases_completed = 0;
	let result = (|| -> Result<(String, usize)> {
		phases_started += 1;
		let parent = cohort(&packet.parent, packet, &mut counts)?;
		phases_completed += 1;
		phases_started += 1;
		let candidate = cohort(&packet.candidate, packet, &mut counts)?;
		phases_completed += 1;
		if counts.row_attempts != 1024
			|| counts.row_completed != 1024
			|| counts.linear_attempts != 3072
			|| counts.linear_completed != 3072
			|| counts.scalar_products != 11_017_216
		{
			return Err("closed successful work accounting differs".into());
		}
		let raw = output_bytes(&parent, &candidate)?;
		file_io::write_new(destination, &raw)?;
		Ok((hex(&sha256(&raw)), raw.len()))
	})();
	let (status, output_sha, output_size) = match &result {
		Ok((sha, bytes)) => (
			"COMPLETED_NATIVE_SPLIT_FOR_EXTERNAL_COMPARISON",
			sha.as_str(),
			*bytes,
		),
		Err(_) => ("FAILED_NATIVE_SPLIT_NO_RETRY", "", 0),
	};
	println!(
		"{{\"schema\":\"hepta.laya.scorer3-split-worker.v1\",\"status\":\"{status}\",\
		\"source_sha256\":\"{source_sha}\",\"executable_sha256\":\"{executable_sha}\",\
		\"packet_sha256\":\"{input_sha}\",\"output_sha256\":\"{output_sha}\",\
		\"output_bytes\":{output_size},\"counts\":{{\"cohort_attempts\":{phases_started},\
		\"cohort_completed\":{phases_completed},\"row_attempts\":{},\"row_completed\":{},\
		\"linear_attempts\":{},\"linear_completed\":{},\"scalar_products\":{},\
		\"encoder_forwards\":0,\"gradient_steps\":0,\"calibrator_fits\":0,\"label_decodes\":0}},\
		\"suffix_and_output_wall_seconds\":{},\"complete_base_read_by_this_worker\":false,\
		\"base_derivation_receipt_sha_bound\":true,\"private_sources_modified\":false,\
		\"independent_numeric_parity_verified\":false,\"production_eligible\":false}}",
		counts.row_attempts,
		counts.row_completed,
		counts.linear_attempts,
		counts.linear_completed,
		counts.scalar_products,
		began.elapsed().as_secs_f64(),
	);
	result.map(|_| ())
}

fn run() -> Result<()> {
	let args = std::env::args().collect::<Vec<_>>();
	if args.len() != 7 || !matches!(args[1].as_str(), "validate" | "run") {
		return Err(
			"usage: run|validate PACKET PACKET_SHA SOURCE_SHA EXECUTABLE_SHA NEW_OUTPUT".into(),
		);
	}
	if !file_io::valid_sha(&args[3])
		|| !file_io::valid_sha(&args[4])
		|| !file_io::valid_sha(&args[5])
		|| source_identity() != args[4]
	{
		return Err("compiled source identity differs before input decoding".into());
	}
	let executable = std::env::current_exe().map_err(|e| e.to_string())?;
	file_io::read_pinned(&executable, &args[5], 2_000_000)?;
	let raw = file_io::read_pinned(Path::new(&args[2]), &args[3], profile::PACKET_CAP)?;
	let packet = profile::decode(&raw)?;
	if args[1] == "validate" {
		println!(
			"{{\"status\":\"PASS_PROFILE_ONLY\",\"source_sha256\":\"{}\",\
			\"packet_sha256\":\"{}\",\"rows\":512,\"cohort_attempts\":0,\
			\"encoder_forwards\":0,\"suffix_row_calls\":0,\"production_eligible\":false}}",
			args[4], args[3],
		);
		return Ok(());
	}
	execute(&packet, &args[3], &args[4], &args[5], Path::new(&args[6]))
}

fn main() {
	if let Err(error) = run() {
		eprintln!("LAYA_SCORER3_QUALIFICATION_FAILED: {error}");
		std::process::exit(1);
	}
}
