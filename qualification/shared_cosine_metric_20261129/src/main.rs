// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded standalone research adapter for the shared cosine metric kernel.

use hepta_shared_cosine_metric::metric;

use metric::{Input, Matrix, Result};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::Path;

const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

struct Reader {
	bytes: Vec<u8>,
	position: usize,
}

impl Reader {
	fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
		let end = self
			.position
			.checked_add(N)
			.ok_or("binary offset overflow")?;
		let value = self
			.bytes
			.get(self.position..end)
			.ok_or("truncated binary input")?;
		let mut output = [0; N];
		output.copy_from_slice(value);
		self.position = end;
		Ok(output)
	}
	fn u32(&mut self) -> Result<usize> {
		Ok(u32::from_le_bytes(self.take()?) as usize)
	}
	fn matrix(&mut self, rows: usize, cols: usize) -> Result<Matrix> {
		let count = rows.checked_mul(cols).ok_or("matrix size overflow")?;
		let length = count.checked_mul(8).ok_or("matrix bytes overflow")?;
		if length > self.bytes.len().saturating_sub(self.position) {
			return Err("truncated matrix".into());
		}
		let mut values = Vec::with_capacity(count);
		for _ in 0..count {
			values.push(f64::from_le_bytes(self.take()?));
		}
		Matrix::new(rows, cols, values)
	}
}

fn load(path: &Path) -> Result<Input> {
	let mut file = File::open(path).map_err(|e| e.to_string())?;
	let metadata = file.metadata().map_err(|e| e.to_string())?;
	if !metadata.is_file() || metadata.len() > MAX_INPUT_BYTES {
		return Err("input must be a regular file of at most 16 MiB".into());
	}
	let mut bytes = Vec::new();
	Read::by_ref(&mut file)
		.take(MAX_INPUT_BYTES + 1)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	if bytes.len() as u64 != metadata.len() || bytes.len() as u64 > MAX_INPUT_BYTES {
		return Err("input length changed during read or exceeded bound".into());
	}
	let mut r = Reader { bytes, position: 0 };
	if r.take::<8>()? != *b"HCOSM1\0\0" {
		return Err("unknown input binary schema".into());
	}
	let (n, c, d, o) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
	if n > 8192 || c > 128 || d > 128 || o > 512 || n == 0 || c < 2 || d == 0 || o == 0 {
		return Err("input dimensions exceed fixed domain".into());
	}
	let weights = r.matrix(d, o)?;
	let keys = r.matrix(n, d)?;
	let text = r.matrix(c, d)?;
	let direction = r.matrix(d, o)?;
	let mut labels = Vec::with_capacity(n);
	for _ in 0..n {
		labels.push(r.u32()?);
	}
	if r.position != r.bytes.len() {
		return Err("trailing binary input bytes".into());
	}
	Ok(Input {
		weights,
		keys,
		text,
		direction,
		labels,
	})
}

fn write(path: &Path, input: &Input, output: &metric::Output) -> Result<()> {
	// A qualification file is create-only. This is not a runtime artifact publisher.
	let file = OpenOptions::new()
		.write(true)
		.create_new(true)
		.open(path)
		.map_err(|e| e.to_string())?;
	let mut file = BufWriter::with_capacity(65536, file);
	file.write_all(b"HCOSO1\0\0").map_err(|e| e.to_string())?;
	for value in [
		input.keys.rows,
		input.text.rows,
		input.weights.rows,
		input.weights.cols,
	] {
		file.write_all(&(value as u32).to_le_bytes())
			.map_err(|e| e.to_string())?;
	}
	file.write_all(&output.loss.to_le_bytes())
		.map_err(|e| e.to_string())?;
	file.write_all(&output.compute_seconds.to_le_bytes())
		.map_err(|e| e.to_string())?;
	file.write_all(&output.scalar_work_upper_bound.to_le_bytes())
		.map_err(|e| e.to_string())?;
	for matrix in [
		&output.scores,
		&output.gradient_metric,
		&output.gradient_weights,
		&output.score_jvp,
		&output.ggn_weights,
		&output.metric,
	] {
		for value in &matrix.values {
			file.write_all(&value.to_le_bytes())
				.map_err(|e| e.to_string())?;
		}
	}
	file.flush().map_err(|e| e.to_string())?;
	Ok(())
}

fn run() -> Result<()> {
	let args: Vec<_> = std::env::args_os().collect();
	if args.len() != 3 && args.len() != 4 {
		return Err("usage: shared-cosine-metric INPUT OUTPUT [--scores-only]".into());
	}
	let input = load(Path::new(&args[1]))?;
	if args.len() == 4 {
		if args[3] != "--scores-only" {
			return Err("unknown command mode".into());
		}
		let (loss, scores) = metric::scores_only(&input)?;
		let mut output = Vec::with_capacity(scores.values.len() * 8);
		for value in scores.values {
			output.extend_from_slice(&value.to_le_bytes());
		}
		let mut file = OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(Path::new(&args[2]))
			.map_err(|e| e.to_string())?;
		file.write_all(&output).map_err(|e| e.to_string())?;
		println!("{{\"loss\":{loss},\"score_contexts\":1,\"gradient_evaluations\":0}}");
		return Ok(());
	}
	let output = metric::evaluate(&input)?;
	write(Path::new(&args[2]), &input, &output)?;
	println!(
		"{{\"schema\":\"hepta.shared-cosine-metric.v1\",\"rows\":{},\"text\":{},\"features\":{},\"embedding\":{},\"loss\":{},\"native_compute_seconds\":{},\"scalar_work_upper_bound\":{},\"score_contexts\":1,\"score_jvps\":1,\"score_vjps\":2,\"ggn_hvps\":1,\"gradient_evaluations\":1,\"backward_autograd_calls\":0,\"optimizer_steps\":0,\"model_edits\":0,\"activation\":false}}",
		input.keys.rows,
		input.text.rows,
		input.weights.rows,
		input.weights.cols,
		output.loss,
		output.compute_seconds,
		output.scalar_work_upper_bound
	);
	Ok(())
}

fn main() {
	if let Err(error) = run() {
		eprintln!("{error}");
		std::process::exit(1);
	}
}
