// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed three-arm paired proposal. Every derivative belongs to the unchanged original compiler.
use hepta_shared_cosine_compiler::{compiler, selection, source};
use hepta_shared_cosine_gauge::{Frame, solve_projected_ball};
use hepta_shared_cosine_metric::metric::Result;
use hepta_shared_cosine_source_adapter::sha256;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};
#[path = "../gauge_worker_io.rs"]
mod io;
use io::{Journal, bounded_read, owned_directory, phase, pretty, publish};

fn dot(a: &[f64], b: &[f64]) -> f64 {
	a.iter().zip(b).map(|(x, y)| x * y).sum()
}
fn vector(value: &Value, count: usize) -> Result<Vec<f64>> {
	let data = value.as_array().ok_or("compiler vector missing")?;
	if data.len() != count {
		return Err("compiler vector extent differs".into());
	}
	data.iter()
		.map(|v| {
			v.as_f64()
				.filter(|x| x.is_finite())
				.ok_or_else(|| "nonfinite compiler vector".into())
		})
		.collect()
}
fn scalar(value: &Value) -> Result<f64> {
	value
		.as_f64()
		.filter(|x| x.is_finite())
		.ok_or_else(|| "finite numerical evidence missing".into())
}
fn quadratic(a: &[f64], h: &[f64]) -> f64 {
	a.iter()
		.enumerate()
		.map(|(i, x)| x * dot(&h[i * a.len()..(i + 1) * a.len()], a))
		.sum()
}
fn identity() -> Value {
	let files: &[(&str, &[u8])] = &[
		("gauge/worker.rs", include_bytes!("gauge_compiler.rs")),
		("gauge/io.rs", include_bytes!("../gauge_worker_io.rs")),
		("gauge/lib.rs", include_bytes!("../lib.rs")),
		("gauge/Cargo.toml", include_bytes!("../../Cargo.toml")),
		("gauge/Cargo.lock", include_bytes!("../../Cargo.lock")),
		(
			"compiler/compiler.rs",
			include_bytes!("../../../shared_cosine_compiler_20261129/src/compiler.rs"),
		),
		(
			"compiler/source.rs",
			include_bytes!("../../../shared_cosine_compiler_20261129/src/source.rs"),
		),
		(
			"compiler/solver.rs",
			include_bytes!("../../../shared_cosine_compiler_20261129/src/solver.rs"),
		),
		(
			"compiler/selection.rs",
			include_bytes!("../../../shared_cosine_compiler_20261129/src/selection.rs"),
		),
		(
			"metric/metric.rs",
			include_bytes!("../../../shared_cosine_metric_20261129/src/metric.rs"),
		),
		(
			"metric/differential.rs",
			include_bytes!("../../../shared_cosine_metric_20261129/src/metric_differential.rs"),
		),
		(
			"source_adapter/lib.rs",
			include_bytes!("../../../shared_cosine_source_adapter_20261129/src/lib.rs"),
		),
		(
			"source_adapter/profile.rs",
			include_bytes!("../../../shared_cosine_source_adapter_20261129/src/profile.rs"),
		),
	];
	let hashes: BTreeMap<_, _> = files
		.iter()
		.map(|(name, bytes)| (*name, sha256(bytes)))
		.collect();
	json!({"source_files":hashes,"source_commit_build_claim":option_env!("HEPTA_COMPILER_SOURCE_COMMIT"),
		"external_build_claim_is_not_independent_identity":true})
}
fn keep_selection(compiled: &compiler::Compilation) -> Value {
	let record = compiled.evidence["selection"]["candidates"][0].clone();
	json!({"index":0,"name":"keep","candidates":[record],
		"parent":compiled.evidence["selection"]["parent"],"dev_score_contexts":0,
		"fallback_uses_original_parent_dev":true,"held_used_for_selection":false})
}
fn projected(
	data: &source::Data,
	original: &compiler::Compilation,
	frame: &Frame,
	remove_scale: bool,
	journal: &mut Journal,
	deadline: Instant,
) -> Result<(Vec<u8>, Value)> {
	let name = if remove_scale {
		"scale_free"
	} else {
		"horizontal"
	};
	if Instant::now() >= deadline {
		return Err("paired proposal deadline exceeded".into());
	}
	let projection = phase(
		journal,
		&format!("{name}.project"),
		json!({"lyapunov_direction_solves":16}),
		|| frame.project(&original.directions, remove_scale),
	)?;
	let g = vector(&original.evidence["projected_gradient"], 16)?;
	let new_f = vector(&original.evidence["new_fisher"], 256)?;
	let old_f = vector(&original.evidence["old_fisher"], 256)?;
	let fisher: Vec<f64> = new_f.iter().zip(&old_f).map(|(a, b)| a + b).collect();
	let contracted: Vec<f64> = projection
		.directions
		.iter()
		.map(|d| dot(&d.values, &original.gradient))
		.collect();
	let difference: Vec<f64> = contracted.iter().zip(&g).map(|(a, b)| a - b).collect();
	let contraction_relative = dot(&difference, &difference).sqrt() / dot(&g, &g).sqrt().max(1e-12);
	if !contraction_relative.is_finite() || contraction_relative > 1e-9 {
		return Err("projected full-gradient contraction changed beyond 1e-9".into());
	}
	// The completed original Prepared context already refused every train/text norm <= epsilon.
	// L(P_h D)=L(D), and L(P_q D)=L(D)-2cG. This reuses its same analytic score Jacobian.
	let radius = scalar(&original.evidence["ball"]["radius"])?;
	let (alpha, solver) = phase(
		journal,
		&format!("{name}.generalized_ball"),
		json!({"symmetric_eigensolves":2}),
		|| solve_projected_ball(&projection.norm_gram, &fisher, &g, radius),
	)?;
	if scalar(&solver["norm_geometry"]["maximum_eigenvalue"])? > 1.0 + 1e-8 {
		return Err("projected basis norm is not contractive".into());
	}
	let predicted = dot(&g, &alpha)
		+ 0.5 * quadratic(&alpha, &fisher)
		+ 0.001 * quadratic(&alpha, &projection.norm_gram);
	let original_predicted = scalar(&original.evidence["predicted_objective_delta"])?;
	if !predicted.is_finite()
		|| predicted > original_predicted + 1e-8 * (1.0 + original_predicted.abs())
	{
		return Err("projected local surrogate did not satisfy declared comparison".into());
	}
	let mut delta = vec![0.0; 96 * 256];
	for (a, d) in alpha.iter().zip(&projection.directions) {
		for (out, value) in delta.iter_mut().zip(&d.values) {
			*out += a * value;
		}
	}
	if delta.iter().any(|x| !x.is_finite()) {
		return Err("nonfinite projected delta".into());
	}
	let norm = dot(&delta, &delta).sqrt();
	if !norm.is_finite() || norm > radius * (1.0 + 1e-10) {
		return Err("projected factor exceeded radius".into());
	}
	let selected = phase(
		journal,
		&format!("{name}.dev_selection"),
		json!({"dev_score_contexts":4}),
		|| selection::choose(data, &delta, deadline),
	)?;
	Ok((
		selected.selected,
		json!({"status":"compiled","selection":selected.evidence,
		"geometry":projection.evidence,"solver":solver,
		"reuse":{"original_train_context":true,"original_gradient":true,"original_sixteen_jvps":true,
			"new_derivative_calls":0,"original_analytic_gradient_cost_remains":1,
			"normalization_domain":"original train/text Prepared context succeeded without clamp",
			"finite_step_checked_by_original_dev_selection":true},
		"gradient_contraction_relative_l2":contraction_relative,"unrounded_delta_norm":norm,
		"local_surrogate_original":original_predicted,"local_surrogate_projected":predicted,
		"local_surrogate_improvement":original_predicted-predicted,
		"coefficient_norm_squared":dot(&alpha,&alpha),
		"delta_sha256":sha256(&delta.iter().flat_map(|x|x.to_le_bytes()).collect::<Vec<_>>()),
		"finite_step_quality_proved":false,"new_world_safety_proved":false}),
	))
}
fn compute(data: &source::Data, directory: &Path, journal: &mut Journal) -> Result<Value> {
	let start = Instant::now();
	let deadline = start + Duration::from_secs(110);
	let original_cost = json!({"train_score_contexts":1,"target_ce_gradients":1,"exact_two_sided_jvps":16,
		"svd":1,"symmetric_eigensolves":1,"dev_score_contexts":4});
	let original = phase(journal, "original_compile", original_cost, || {
		compiler::compile(data)
	})?;
	let expected = match data.seed {
		137 => "4eb45c76de364257cebc17f1ef04c8f9614d76d8b45f3e64553548c4c0747a24",
		311 => "37d9241390593989649c51b7e2ee69c0ac3e3755fa0fd43d8a33a349b9d9c6fc",
		557 => "ab2d1d5b9ceffa7288699d3544877c31a7637e7cf3ef9b958bd0f75c6941ddc4",
		_ => return Err("fixed parent seed differs".into()),
	};
	if sha256(&original.selected) != expected {
		return Err("unchanged original compiler head differs from frozen native V4".into());
	}
	let mut arms = BTreeMap::new();
	let original_sha = publish(directory, "original.f32", &original.selected)?;
	arms.insert(
		"original",
		json!({"status":"compiled","selected_sha256":original_sha,
		"selection":original.evidence["selection"],"original_exact_head_parity":true,
		"local_surrogate_original":original.evidence["predicted_objective_delta"],
		"unrounded_delta_norm":original.evidence["unrounded_delta_norm"],
		"gradient_contraction_relative_l2":original.evidence["gradient_contraction_relative_l2"]}),
	);
	let frame = phase(
		journal,
		"shared_frame",
		json!({"symmetric_eigensolves":1}),
		|| Frame::new(&data.train.weights),
	);
	for (name, remove_scale) in [("horizontal", false), ("scale_free", true)] {
		let proposal = match &frame {
			Ok(value) => projected(data, &original, value, remove_scale, journal, deadline),
			Err(error) => Err(format!("shared frame refused: {error}")),
		};
		let (bytes, mut evidence) = match proposal {
			Ok(value) => value,
			Err(error) => (
				data.parent_bytes.clone(),
				json!({"status":"abstained","reason":error,
				"selection":keep_selection(&original),"fallback":"original parent words","automatic_retry":false}),
			),
		};
		let digest = publish(directory, &format!("{name}.f32"), &bytes)?;
		evidence["selected_sha256"] = json!(digest);
		arms.insert(name, evidence);
	}
	Ok(
		json!({"schema":"hepta.shared-gauge.paired-proposal.v1","completed":true,"seed":data.seed,
		"source":data.source_binding,"arms":arms,"cost":journal.summary(),
		"cooperative_compute_seconds":start.elapsed().as_secs_f64(),
		"held_loaded":false,"gradient_free":false,"network_autograd":false,"optimizer_updates":0,
		"encoder_forwards":0,"whole_checkpoint_written":false,"promotion":false,
		"mathematical_guarantee":"conditional local surrogate only; F32 and held must be checked independently"}),
	)
}
fn run() -> Result<()> {
	let args: Vec<_> = std::env::args_os().skip(1).collect();
	if args.len() != 3 {
		return Err(
			"usage: gauge_compiler ORIGINAL_PARENT_PT ORIGINAL_BASIS_NPZ NEW_OUTPUT_DIRECTORY"
				.into(),
		);
	}
	let directory = PathBuf::from(&args[2]);
	owned_directory(&directory)?;
	let parent = bounded_read(Path::new(&args[0]), 4 * 1024 * 1024)?;
	let basis = bounded_read(Path::new(&args[1]), 4 * 1024 * 1024)?;
	let data = source::load(&parent, &basis)?;
	let exe = std::env::current_exe().map_err(|e| e.to_string())?;
	let intent = json!({"schema":"hepta.shared-gauge.paired-intent.v1","seed":data.seed,
		"source":data.source_binding,"implementation":identity(),
		"executable_sha256":sha256(&bounded_read(&exe,64*1024*1024)?),
		"upper_bounds":{"train_score_contexts":1,"target_ce_gradients":1,"exact_two_sided_jvps":16,
			"svd":1,"symmetric_eigensolves":6,"lyapunov_direction_solves":32,"dev_score_contexts":12},
		"max_cooperative_seconds":110,"external_hard_budget_required":true,
		"held_loaded":false,"retry":false,"promotion":false,
		"output_scope":"owned offline research directory; not a live MCP capability"});
	let intent_sha = publish(&directory, "INTENT.json", &pretty(&intent)?)?;
	let mut journal = Journal::new(&directory)?;
	match compute(&data, &directory, &mut journal) {
		Ok(mut result) => {
			result["intent_sha256"] = json!(intent_sha);
			let digest = publish(&directory, "RESULT.json", &pretty(&result)?)?;
			println!(
				"{}",
				json!({"completed":true,"seed":data.seed,"result_sha256":digest,"promotion":false})
			);
			Ok(())
		}
		Err(error) => {
			let failure = json!({"schema":"hepta.shared-gauge.paired-failure.v1","completed":false,
				"intent_sha256":intent_sha,"error":error,"cost":journal.summary(),"retry":false,"promotion":false});
			let _ = publish(&directory, "FAILURE.json", &pretty(&failure)?);
			Err(error)
		}
	}
}
fn main() -> ExitCode {
	match run() {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			eprintln!("{error}");
			ExitCode::FAILURE
		}
	}
}
