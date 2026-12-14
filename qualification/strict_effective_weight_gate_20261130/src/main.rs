// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! CLI for the pure numeric gate. Reads only a bounded manifest and six fixed
//! F32LE files under the caller-provided directory. No model or private data is
//! embedded. Content hashes must be authenticated externally before admission.
#![forbid(unsafe_code)]
use hepta_strict_weight_gate::{
	aggregate, classify, f32_q48_interval, inspect_pair, squared_q64_interval, Checked, Interval,
	LayerResult, Mask, Spec, Verdict, MAX_TARGET_COORDS,
};
use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;

fn regular_input(path: &Path) -> Checked<File> {
	let metadata = std::fs::symlink_metadata(path).map_err(|e| format!("INPUT_METADATA: {e}"))?;
	if !metadata.file_type().is_file() {
		return Err("INPUT_NOT_REGULAR_FILE".into());
	}
	File::open(path).map_err(|e| format!("INPUT_OPEN: {e}"))
}

/// A bounded header binds known names, shape, byte count, and externally
/// authenticated SHA256 identifiers. It never selects an arbitrary file path.
/// The CLI deliberately does not claim that syntactic SHA fields authenticate
/// content: the caller must verify hashes and source identity externally.
fn validate_manifest(directory: &Path, specs: &[Spec]) -> Checked<()> {
	let file = regular_input(&directory.join("files.tsv"))?;
	if file
		.metadata()
		.map_err(|e| format!("INPUT_METADATA: {e}"))?
		.len() > 8192
	{
		return Err("MANIFEST_SIZE_LIMIT".into());
	}
	let mut data = Vec::new();
	file.take(8193)
		.read_to_end(&mut data)
		.map_err(|e| format!("INPUT_READ: {e}"))?;
	if data.len() > 8192 {
		return Err("MANIFEST_SIZE_LIMIT".into());
	}
	let text = std::str::from_utf8(&data).map_err(|_| "MANIFEST_NOT_UTF8")?;
	let mut lines = text.lines();
	if lines.next() != Some("layer\tkind\tfile\tbytes\tsha256\trows\tcols") {
		return Err("MANIFEST_HEADER_MISMATCH".into());
	}
	let mut seen = HashSet::new();
	for line in lines {
		if line.is_empty() {
			continue;
		}
		let cells: Vec<&str> = line.split('\t').collect();
		if cells.len() != 7 {
			return Err("MANIFEST_FIELD_COUNT".into());
		}
		let spec = specs
			.iter()
			.find(|s| s.name == cells[0])
			.ok_or("MANIFEST_UNKNOWN_TARGET")?;
		if !matches!(cells[1], "parent" | "child") {
			return Err("MANIFEST_UNKNOWN_ROLE".into());
		}
		let expected_name = format!("{}_{}.f32le", spec.name.replace('.', "_"), cells[1]);
		if cells[2] != expected_name {
			return Err("MANIFEST_PATH_NOT_FIXED_TARGET".into());
		}
		let bytes = cells[3]
			.parse::<usize>()
			.map_err(|_| "MANIFEST_BYTE_COUNT")?;
		let rows = cells[5]
			.parse::<usize>()
			.map_err(|_| "MANIFEST_ROW_COUNT")?;
		let cols = cells[6]
			.parse::<usize>()
			.map_err(|_| "MANIFEST_COLUMN_COUNT")?;
		if rows != spec.rows
			|| cols != spec.cols
			|| bytes != spec.count()?.checked_mul(4).ok_or("INPUT_SIZE_OVERFLOW")?
		{
			return Err("MANIFEST_SHAPE_OR_BYTE_COUNT_MISMATCH".into());
		}
		if cells[4].len() != 64
			|| !cells[4]
				.bytes()
				.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
		{
			return Err("MANIFEST_SHA256_SYNTAX".into());
		}
		if !seen.insert((cells[0].to_owned(), cells[1].to_owned())) {
			return Err("MANIFEST_DUPLICATE_TARGET".into());
		}
	}
	if seen.len()
		!= specs
			.len()
			.checked_mul(2)
			.ok_or("MANIFEST_COUNT_OVERFLOW")?
	{
		return Err("MANIFEST_MISSING_TARGET".into());
	}
	Ok(())
}

fn read_f32_bits(path: &Path, expected: usize) -> Checked<Vec<u32>> {
	let bytes = expected.checked_mul(4).ok_or("INPUT_SIZE_OVERFLOW")?;
	if expected > MAX_TARGET_COORDS {
		return Err("TARGET_COORDINATE_LIMIT".into());
	}
	let file = regular_input(path)?;
	let length = file
		.metadata()
		.map_err(|e| format!("INPUT_METADATA: {e}"))?
		.len();
	if length != bytes as u64 {
		return Err("F32_INPUT_LENGTH_MISMATCH".into());
	}
	let limit = bytes.checked_add(1).ok_or("INPUT_SIZE_OVERFLOW")?;
	let mut data = Vec::with_capacity(bytes);
	file.take(limit as u64)
		.read_to_end(&mut data)
		.map_err(|e| format!("INPUT_READ: {e}"))?;
	if data.len() != bytes {
		return Err("F32_INPUT_CHANGED_OR_TRUNCATED".into());
	}
	Ok(data
		.chunks_exact(4)
		.map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
		.collect())
}

fn layer_json(layer: &LayerResult) -> String {
	format!(
		concat!(
			"{{\"name\":\"{}\",\"status\":\"{}\",\"full_coordinates\":{},",
			"\"allowed_coordinates\":{},\"changed_bits_coordinates\":{},",
			"\"parent_q64_lower\":\"{}\",\"parent_q64_upper\":\"{}\",",
			"\"delta_q64_lower\":\"{}\",\"delta_q64_upper\":\"{}\",",
			"\"parent_exact_q48_points\":{},\"edit_exact_q48_pairs\":{}}}"
		),
		layer.name(),
		layer.verdict().label(),
		layer.full(),
		layer.allowed(),
		layer.changed(),
		layer.parent().lo,
		layer.parent().hi,
		layer.delta().lo,
		layer.delta().hi,
		layer.parent_exact_q48_points(),
		layer.edit_exact_q48_pairs()
	)
}

fn scalar(p: u32, c: u32) -> Checked<LayerResult> {
	inspect_pair(
		Spec {
			name: "scalar",
			rows: 1,
			cols: 1,
			mask: Mask::FirstRows(1),
		},
		&[p],
		&[c],
	)
}

fn actual(directory: &Path) -> Checked<String> {
	let specs = [
		Spec {
			name: "scorer.1",
			rows: 768,
			cols: 768,
			mask: Mask::FirstRows(4),
		},
		Spec {
			name: "scorer.3",
			rows: 1,
			cols: 768,
			mask: Mask::FirstRows(1),
		},
		Spec {
			name: "act_head.2",
			rows: 2,
			cols: 256,
			mask: Mask::FirstColumns(64),
		},
	];
	let mut layers = Vec::new();
	validate_manifest(directory, &specs)?;
	for spec in specs {
		let count = spec.count()?;
		let stem = spec.name.replace('.', "_");
		let pb = read_f32_bits(&directory.join(format!("{stem}_parent.f32le")), count)?;
		let cb = read_f32_bits(&directory.join(format!("{stem}_child.f32le")), count)?;
		let layer = inspect_pair(spec, &pb, &cb)?;
		layers.push(layer);
	}
	let aggregate = aggregate(&specs, &layers)?;
	Ok(format!(concat!("{{\"schema\":\"hepta.strict-effective-weight-gate.v1\",",
        "\"status\":\"{}\",\"quantization\":\"original_f32_directed_q48_intervals\",",
        "\"production_writes\":0,\"model_forwards\":0,\"layers\":[{}],",
        "\"global\":{{\"status\":\"{}\",\"parent_q64_lower\":\"{}\",",
        "\"parent_q64_upper\":\"{}\",\"delta_q64_lower\":\"{}\",",
        "\"delta_q64_upper\":\"{}\",\"multiplier\":160000}},",
        "\"scope\":\"numeric admission only; input hashes must be bound externally; no efficacy claim\"}}"),
        aggregate.overall.label(),layers.iter().map(layer_json).collect::<Vec<_>>().join(","),
        aggregate.global.label(),aggregate.parent.lo,aggregate.parent.hi,aggregate.delta.lo,aggregate.delta.hi))
}

fn self_test() -> Checked<String> {
	let fa = scalar(0x3a83_126f, 0x3a83_ba35)?;
	let fr = scalar(0x3a83_98a6, 0x3a84_4117)?;
	if fa.verdict() != Verdict::Reject {
		return Err("FALSE_ACCEPT_COUNTEREXAMPLE_NOT_REJECTED".into());
	}
	if fr.verdict() != Verdict::Pass {
		return Err("FALSE_REJECT_COUNTEREXAMPLE_NOT_ACCEPTED".into());
	}
	let tiny = scalar(1, 2)?;
	if tiny.verdict() != Verdict::RequireExact {
		return Err("SUBNORMAL_UNCERTAINTY_NOT_PRESERVED".into());
	}
	let unchanged = scalar(1.0f32.to_bits(), 1.0f32.to_bits())?;
	if unchanged.verdict() != Verdict::Pass {
		return Err("ZERO_DELTA_NOT_ACCEPTED".into());
	}
	for bits in [
		0x7fc0_0000,
		0x7f80_0000,
		0xff80_0000,
		0x4600_0001,
		0xc600_0001,
	] {
		if f32_q48_interval(bits).is_ok() {
			return Err("INVALID_F32_ACCEPTED".into());
		}
	}
	for bits in [0x0000_0000, 0x8000_0000, 0x4600_0000, 0xc600_0000] {
		if f32_q48_interval(bits).is_err() {
			return Err("CLOSED_DOMAIN_ENDPOINT_REJECTED".into());
		}
	}
	if squared_q64_interval(Interval {
		lo: i128::MAX,
		hi: i128::MAX,
	})
	.is_ok()
		|| classify(
			Interval {
				lo: i128::MAX,
				hi: i128::MAX,
			},
			Interval { lo: 1, hi: 1 },
			40_000,
		)
		.is_ok()
		|| squared_q64_interval(Interval {
			lo: i128::MIN,
			hi: i128::MIN,
		})
		.is_ok()
	{
		return Err("INTEGER_OVERFLOW_ACCEPTED".into());
	}
	let spec = Spec {
		name: "mask_test",
		rows: 1,
		cols: 2,
		mask: Mask::FirstColumns(1),
	};
	if inspect_pair(
		spec,
		&[1.0f32.to_bits(), 2.0f32.to_bits()],
		&[1.0f32.to_bits(), 3.0f32.to_bits()],
	)
	.is_ok()
	{
		return Err("OUT_OF_MASK_EDIT_ACCEPTED".into());
	}
	Ok(format!(
		concat!(
			"{{\"schema\":\"hepta.strict-gate-public-self-test.v1\",",
			"\"status\":\"PASS\",\"false_accept_case\":{},\"false_reject_case\":{},",
			"\"subnormal_case\":{},\"invalid_number_rejections\":5,",
			"\"overflow_checks\":3,\"out_of_mask_rejection\":true,\"private_inputs\":false}}"
		),
		layer_json(&fa),
		layer_json(&fr),
		layer_json(&tiny)
	))
}

fn parse_bits(text: &str) -> Checked<u32> {
	u32::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16)
		.map_err(|_| "INVALID_HEX_F32_BITS".into())
}

fn run() -> Checked<String> {
	let args: Vec<String> = env::args().collect();
	match args.get(1).map(String::as_str) {
		Some("self-test") if args.len() == 2 => self_test(),
		Some("actual") if args.len() == 3 => actual(Path::new(&args[2])),
		Some("scalar") if args.len() == 4 => Ok(layer_json(&scalar(
			parse_bits(&args[2])?,
			parse_bits(&args[3])?,
		)?)),
		_ => Err(
			"USAGE: strict_weight_gate self-test | actual DIRECTORY | scalar PARENT_HEX CHILD_HEX"
				.into(),
		),
	}
}

fn main() {
	match run() {
		Ok(output) => println!("{output}"),
		Err(error) => {
			eprintln!("strict_weight_gate: {error}");
			std::process::exit(2);
		}
	}
}
