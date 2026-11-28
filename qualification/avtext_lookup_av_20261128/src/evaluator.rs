// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Fixed lookup AVText shared encoder, with explicit F32 state updates.
//! This draft fork admits only the original 72 texts or the fixed 12-AV/72-text joint batch.
//!
//! There is no autograd, Python, BLAS, task routing, or parameter publication
//! in this module. A new forward always starts with the original reset mass,
//! zero refractory mass, boundary mark, prices and content memory.

use crate::math::{gelu, log1pf, tanhf};
use crate::profile::{Model, Result, ATOMS, GROUPS, LAYERS, ROWS, TICKS, WIDTH};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Graph {
	OriginalActive,
	ConditionalZeroShiftPredictive,
}

#[derive(Default)]
pub struct Counts {
	pub attempts: usize,
	pub completed: usize,
	pub linear_products: usize,
	pub layer_ticks: usize,
	pub group_updates: usize,
	pub sequences: usize,
	pub score_products: usize,
}

pub struct Forward {
	pub pre: Vec<f32>,
	pub embedding: Vec<f32>,
	pub states: Vec<Vec<f32>>,
	pub hidden: Vec<Vec<f32>>,
	pub gelu_samples: Vec<f32>,
}

fn finite(values: &[f32], context: &str) -> Result<()> {
	if values.iter().any(|v| !v.is_finite()) {
		return Err(format!("nonfinite {context}"));
	}
	Ok(())
}

pub fn linear_raw(
	x: &[f32],
	weights: &[f32],
	bias: Option<&[f32]>,
	width: usize,
	outputs: usize,
) -> Result<Vec<f32>> {
	if !x.len().is_multiple_of(width)
		|| weights.len() != width * outputs
		|| bias.is_some_and(|v| v.len() != outputs)
	{
		return Err("linear dimensions".to_string());
	}
	let rows = x.len() / width;
	let mut result = vec![0.0_f32; rows * outputs];
	for row in 0..rows {
		for output in 0..outputs {
			let mut sum = 0.0_f32;
			for input in 0..width {
				// Two F32 operations, deliberately no mul_add/fast-math contract.
				sum += x[row * width + input] * weights[output * width + input];
			}
			if let Some(values) = bias {
				sum += values[output];
			}
			result[row * outputs + output] = sum;
		}
	}
	finite(&result, "linear output")?;
	Ok(result)
}

fn linear(
	model: &Model,
	x: &[f32],
	name: &str,
	bias: bool,
	counts: &mut Counts,
) -> Result<Vec<f32>> {
	let weight = model
		.tensors
		.get(&format!("{name}.weight"))
		.ok_or("linear weight missing")?;
	let bias_value = if bias {
		Some(model.tensor(&format!("{name}.bias"))?)
	} else {
		None
	};
	counts.linear_products += 1;
	linear_raw(
		x,
		&weight.values,
		bias_value,
		weight.shape[1],
		weight.shape[0],
	)
}

pub fn norm_raw(x: &[f32], scale: &[f32], bias: &[f32]) -> Result<Vec<f32>> {
	let width = scale.len();
	if width == 0 || bias.len() != width || !x.len().is_multiple_of(width) {
		return Err("layer norm dimensions".to_string());
	}
	let mut result = Vec::with_capacity(x.len());
	for row in x.chunks_exact(width) {
		let mean = row.iter().copied().sum::<f32>() / width as f32;
		let centered = row.iter().map(|v| *v - mean).collect::<Vec<_>>();
		let variance = centered.iter().map(|v| *v * *v).sum::<f32>() / width as f32;
		let denominator = (variance + 1e-5_f32).sqrt();
		for i in 0..width {
			result.push((centered[i] / denominator) * scale[i] + bias[i]);
		}
	}
	finite(&result, "layer norm")?;
	Ok(result)
}

fn norm(model: &Model, x: &[f32], name: &str) -> Result<Vec<f32>> {
	norm_raw(
		x,
		model.tensor(&format!("{name}.weight"))?,
		model.tensor(&format!("{name}.bias"))?,
	)
}

pub fn unit_raw(x: &[f32], width: usize) -> Result<Vec<f32>> {
	if width == 0 || !x.len().is_multiple_of(width) {
		return Err("unit dimensions".to_string());
	}
	let mut result = Vec::with_capacity(x.len());
	for row in x.chunks_exact(width) {
		let denominator = row
			.iter()
			.map(|v| *v * *v)
			.sum::<f32>()
			.sqrt()
			.max(1e-12_f32);
		result.extend(row.iter().map(|v| *v / denominator));
	}
	finite(&result, "unit normalization")?;
	Ok(result)
}

pub fn interpolate(kernel: &[f32], shift: f32, old: usize, destination: usize) -> f32 {
	let grid = (shift.clamp(-0.8_f32, 0.8_f32) + 0.8_f32) * 2560.0_f32;
	let lo = (grid as usize).min(4095);
	let fraction = grid - lo as f32;
	let a = kernel[(lo * ATOMS + old) * 5 + destination];
	let b = kernel[((lo + 1) * ATOMS + old) * 5 + destination];
	a + (b - a) * fraction
}

pub fn step_mass(
	mass: &[f32; 4],
	refractory: f32,
	reset: &[f32],
	kernel: &[f32],
	shift: f32,
) -> ([f32; 4], f32) {
	let mut flow = 0.0_f32;
	let mut next = [0.0_f32; 4];
	for (old, old_mass) in mass.iter().copied().enumerate() {
		flow += old_mass * interpolate(kernel, shift, old, 4);
		for (destination, value) in next.iter_mut().enumerate() {
			*value += old_mass * interpolate(kernel, shift, old, destination);
		}
	}
	for destination in 0..ATOMS {
		// Reset uses the PREVIOUS tick refractory mass, not this tick's flow.
		next[destination] += refractory * reset[destination];
	}
	(next, flow)
}

pub fn text_front(model: &Model, tokens: &[usize]) -> Result<Vec<f32>> {
	model.validate()?;
	if tokens.len() != ROWS * TICKS || tokens.iter().any(|v| *v >= 60) {
		return Err("fixed token cohort dimensions".to_string());
	}
	let word = model.tensor("word.weight")?;
	let position = model.tensor("position")?;
	let type_code = model.tensor("type_code")?;
	let mut h = vec![0.0_f32; ROWS * TICKS * WIDTH];
	for row in 0..ROWS {
		for tick in 0..TICKS {
			for channel in 0..WIDTH {
				h[(row * TICKS + tick) * WIDTH + channel] = (word
					[tokens[row * TICKS + tick] * WIDTH + channel]
					+ position[tick * WIDTH + channel])
					+ type_code[WIDTH + channel];
			}
		}
	}
	Ok(h)
}

pub fn forward(
	model: &Model,
	tokens: &[usize],
	graph: Graph,
	trace: bool,
	counts: &mut Counts,
) -> Result<Forward> {
	encode_front(
		model,
		text_front(model, tokens)?,
		ROWS,
		graph,
		trace,
		counts,
	)
}

pub fn encode_front(
	model: &Model,
	mut h: Vec<f32>,
	rows: usize,
	graph: Graph,
	trace: bool,
	counts: &mut Counts,
) -> Result<Forward> {
	model.validate()?;
	if ![ROWS, ROWS + 12].contains(&rows) || h.len() != rows * TICKS * WIDTH {
		return Err("closed text-or-joint front dimensions".to_string());
	}
	finite(&h, "encoder initial front")?;
	counts.attempts += 1;
	counts.sequences += rows;
	let reset = model.tensor("law.reset")?;
	let kernel = model.tensor("law.kernel")?;
	let pmid = model.tensor("law.pmid")?;
	let pd = model.tensor("law.pd")?;
	let kappa = model.tensor("law.kappa")?[0];
	let mut lower = vec![0.0_f32; rows * TICKS * GROUPS];
	let mut layer_states = Vec::new();
	let mut layer_hidden = Vec::new();
	let mut gelu_samples = Vec::new();
	for layer in 0..LAYERS {
		let base = format!("mixer.{layer}");
		let x = norm(model, &h, &format!("n1.{layer}"))?;
		let mut drive = linear(model, &x, &format!("{base}.drive"), true, counts)?;
		let values = linear(model, &x, &format!("{base}.value"), true, counts)?;
		if layer > 0 {
			let wire = linear(model, &lower, &format!("{base}.wire"), false, counts)?;
			for (d, v) in drive.iter_mut().zip(wire) {
				*d += v;
			}
		}
		let feedback = model.tensor(&format!("{base}.feedback"))?;
		let mut refractory = vec![0.0_f32; rows * GROUPS];
		let mut old_boundary = vec![0.0_f32; rows * GROUPS];
		let mut prices = vec![0.0_f32; rows * GROUPS * 2];
		let mut mass = vec![[0.0_f32; 4]; rows * GROUPS];
		for state in &mut mass {
			state.copy_from_slice(reset);
		}
		let mut memory = vec![0.0_f32; rows * WIDTH];
		let mut content = vec![0.0_f32; rows * TICKS * WIDTH];
		let mut marks = vec![0.0_f32; rows * TICKS * GROUPS];
		let mut features = vec![0.0_f32; rows * TICKS * GROUPS * 5];
		let mut states = if trace {
			vec![0.0_f32; rows * TICKS * GROUPS * 10]
		} else {
			Vec::new()
		};
		for tick in 0..TICKS {
			counts.layer_ticks += 1;
			counts.group_updates += rows * GROUPS;
			let recurrence = linear(
				model,
				&old_boundary,
				&format!("{base}.recurrent"),
				false,
				counts,
			)?;
			for row in 0..rows {
				for group in 0..GROUPS {
					let index = row * GROUPS + group;
					let clock_index = (row * TICKS + tick) * GROUPS + group;
					let drive_t = drive[clock_index] + recurrence[index];
					let price_drive = tanhf(prices[index * 2]) * feedback[group * 2]
						+ tanhf(prices[index * 2 + 1]) * feedback[group * 2 + 1];
					let u = tanhf(drive_t + price_drive);
					let mark = log1pf(kappa * u);
					let (next, flow) = step_mass(
						&mass[index],
						refractory[index],
						reset,
						kernel,
						old_boundary[index] - mark,
					);
					mass[index] = next;
					refractory[index] = flow;
					old_boundary[index] = mark;
					let active = next.iter().copied().sum::<f32>();
					let mut price = [0.0_f32; 2];
					let mut predictive = 0.0_f32;
					for atom in 0..ATOMS {
						for side in 0..2 {
							price[side] +=
								next[atom] * (pmid[atom * 2 + side] + u * pd[atom * 2 + side]);
						}
						predictive += next[atom] * kernel[(2048 * ATOMS + atom) * 5 + 4];
					}
					prices[index * 2..index * 2 + 2].copy_from_slice(&price);
					marks[clock_index] = mark;
					let third = if graph == Graph::OriginalActive {
						active
					} else {
						predictive
					};
					features[clock_index * 5..clock_index * 5 + 5]
						.copy_from_slice(&[mark, flow, third, price[0], price[1]]);
					for local in 0..6 {
						let channel = group * 6 + local;
						let m_index = row * WIDTH + channel;
						let value = values[(row * TICKS + tick) * WIDTH + channel];
						memory[m_index] = memory[m_index] + (value - memory[m_index]) * flow;
						content[(row * TICKS + tick) * WIDTH + channel] = memory[m_index];
					}
					if trace {
						states[clock_index * 10..clock_index * 10 + 10].copy_from_slice(&[
							next[0], next[1], next[2], next[3], flow, active, mark, price[0],
							price[1], predictive,
						]);
					}
				}
			}
		}
		let y = linear(model, &content, &format!("{base}.output"), true, counts)?;
		let read = linear(model, &features, &format!("{base}.read"), false, counts)?;
		for i in 0..h.len() {
			h[i] += y[i] + read[i];
		}
		let normalized = norm(model, &h, &format!("n2.{layer}"))?;
		let mut ff = linear(model, &normalized, &format!("ff.{layer}.0"), true, counts)?;
		for (i, value) in ff.iter_mut().enumerate() {
			let original = *value;
			*value = gelu(original);
			if trace && i % 257 == 0 {
				gelu_samples.extend_from_slice(&[original, *value]);
			}
		}
		let ff_out = linear(model, &ff, &format!("ff.{layer}.2"), true, counts)?;
		for (dst, value) in h.iter_mut().zip(ff_out) {
			*dst += value;
		}
		finite(&h, "hidden state")?;
		finite(&states, "physical state")?;
		lower = marks;
		if trace {
			layer_states.push(states);
			layer_hidden.push(h.clone());
		}
	}
	let mut last = Vec::with_capacity(rows * WIDTH);
	for row in 0..rows {
		last.extend_from_slice(
			&h[(row * TICKS + TICKS - 1) * WIDTH..(row * TICKS + TICKS) * WIDTH],
		);
	}
	let pre = norm(model, &last, "out.0")?;
	let embedding = unit_raw(&linear(model, &pre, "out.1", false, counts)?, 256)?;
	counts.completed += 1;
	Ok(Forward {
		pre,
		embedding,
		states: layer_states,
		hidden: layer_hidden,
		gelu_samples,
	})
}

#[derive(Clone, Copy)]
pub enum Fold {
	Correct,
	MissingBias,
	WrongFlowSign,
}

pub fn reparameterize(parent: &Model, mode: Fold) -> Result<(Model, usize)> {
	parent.validate()?;
	let mut result = parent.clone();
	let mut changed = 0;
	for layer in 0..LAYERS {
		let read_name = format!("mixer.{layer}.read.weight");
		let bias_name = format!("mixer.{layer}.output.bias");
		let old = parent.tensor(&read_name)?;
		let old_bias = parent.tensor(&bias_name)?;
		let mut read = old.to_vec();
		let mut bias = old_bias.to_vec();
		for output in 0..WIDTH {
			let mut shift = 0.0_f64;
			for group in 0..GROUPS {
				let at = output * 80 + group * 5;
				let sign = if matches!(mode, Fold::WrongFlowSign) {
					1.0_f64
				} else {
					-1.0_f64
				};
				read[at + 1] = (f64::from(old[at + 1]) + sign * f64::from(old[at + 2])) as f32;
				read[at + 2] = 0.0_f32;
				shift += f64::from(old[at + 2]);
			}
			if !matches!(mode, Fold::MissingBias) {
				bias[output] = (f64::from(old_bias[output]) + shift) as f32;
			}
		}
		changed += read
			.iter()
			.zip(old)
			.filter(|(a, b)| a.to_bits() != b.to_bits())
			.count();
		changed += bias
			.iter()
			.zip(old_bias)
			.filter(|(a, b)| a.to_bits() != b.to_bits())
			.count();
		result
			.tensors
			.get_mut(&read_name)
			.ok_or("read tensor disappeared")?
			.values = read;
		result
			.tensors
			.get_mut(&bias_name)
			.ok_or("bias tensor disappeared")?
			.values = bias;
	}
	result.validate()?;
	Ok((result, changed))
}

#[cfg(test)]
#[path = "evaluator_tests.rs"]
mod evaluator_tests;
