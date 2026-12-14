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

//! One offline Weight Workbench operation from pinned source bytes to a frozen
//! candidate, native recomputation, chronological decisions and settlement.
//! The upstream text encoder is represented by pinned post-LayerNorm features.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
compile_error!("the pinned HIA objects require Linux x86_64 GNU");
mod calibration;
#[cfg(test)]
#[path = "core_tests.rs"]
mod core_tests;
pub mod forecast;
pub mod law;
pub mod model;
pub mod panel;
pub mod pwl;
pub mod replay;
use anyhow::{ensure, Result};
use law::Partition;
use model::{digest, Array, Candidate, Logits, Scorer, D};
use panel::Panel;
use pwl::Compiled;
use replay::{Policy, Replay};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs::File, time::Instant};
pub struct Sample {
	pub y: i8,
	pub h: Vec<f32>,
}
pub fn implementation_sha256() -> String {
	let mut bytes = Vec::new();
	for (name, source) in [
		("lib.rs", include_str!("lib.rs")),
		("model.rs", include_str!("model.rs")),
		("panel.rs", include_str!("panel.rs")),
		("law.rs", include_str!("law.rs")),
		("pwl.rs", include_str!("pwl.rs")),
		("replay.rs", include_str!("replay.rs")),
		("calibration.rs", include_str!("calibration.rs")),
		("forecast.rs", include_str!("forecast.rs")),
		("Cargo.toml", include_str!("../Cargo.toml")),
		("build.rs", include_str!("../build.rs")),
		("hia/manifest.json", include_str!("../hia/manifest.json")),
	] {
		bytes.extend_from_slice(&(name.len() as u64).to_le_bytes());
		bytes.extend_from_slice(name.as_bytes());
		bytes.extend_from_slice(&(source.len() as u64).to_le_bytes());
		bytes.extend_from_slice(source.as_bytes());
	}
	digest(&bytes)
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identities {
	pub base_sha256: String,
	pub adapter_sha256: String,
	pub panel_sha256: String,
	#[serde(default)]
	pub objective: pwl::Objective,
}
struct Arm {
	id: String,
	candidate: usize,
	partition: Partition,
	compiled: Compiled,
	c: Replay,
}
fn label_stats(panel: &Panel, z: &[Logits], phase: &str) -> Value {
	let mut n = 0;
	let mut nll = 0.;
	let mut brier = 0.;
	let mut hits = 0;
	let mut daily: BTreeMap<usize, (usize, f64, f64)> = BTreeMap::new();
	for (r, z) in panel.meta.records.iter().zip(z) {
		if !panel.selected(r.slot / 4, phase) || r.y < 0 {
			continue;
		}
		let p = law::probabilities(*z);
		let maximum = z.iter().copied().fold(f64::NEG_INFINITY, f64::max);
		let loss =
			maximum + z.iter().map(|v| (*v - maximum).exp()).sum::<f64>().ln() - z[r.y as usize];
		let score = p
			.iter()
			.enumerate()
			.map(|(k, v)| (v - f64::from(k == r.y as usize)).powi(2))
			.sum::<f64>();
		n += 1;
		nll += loss;
		brier += score;
		let pred = p
			.iter()
			.enumerate()
			.max_by(|a, b| a.1.total_cmp(b.1))
			.map_or(0, |x| x.0);
		hits += usize::from(pred == r.y as usize);
		let e = daily.entry(panel.meta.hours[r.slot / 4].day).or_default();
		e.0 += 1;
		e.1 += loss;
		e.2 += score;
	}
	json!({"n":n,"nll":nll/n as f64,"brier":brier/n as f64,"hits":hits,"day_nll":daily.values().map(|x|x.1/x.0 as f64).sum::<f64>()/daily.len()as f64,"daily":daily.into_iter().map(|(d,(n,l,b))|json!({"day":d,"n":n,"nll":l/n as f64,"brier":b/n as f64})).collect::<Vec<_>>()})
}
pub struct Output {
	pub report: Value,
	pub audit: Value,
	pub source_logits: Vec<Logits>,
	pub selected_logits: Vec<Logits>,
	pub candidate_bytes: Vec<u8>,
	pub all_logits: Vec<Vec<Logits>>,
	pub candidate_images: Vec<Vec<u8>>,
}
pub fn analyze(base: &mut File, source: &[u8], packet: &[u8], ids: &Identities) -> Result<Output> {
	let clock = Instant::now();
	ensure!(
		panel::hash_text(&ids.base_sha256)
			&& panel::hash_text(&ids.adapter_sha256)
			&& panel::hash_text(&ids.panel_sha256),
		"input identity syntax"
	);
	let panel = Panel::parse(packet, &ids.panel_sha256)?;
	model::validate_image(source, &ids.adapter_sha256)?;
	ensure!(
		panel.meta.base_sha256 == ids.base_sha256
			&& panel.meta.adapter_sha256 == ids.adapter_sha256,
		"cross input source binding"
	);
	let scorer = Scorer::capture_file(base, &ids.base_sha256)?;
	let start = Instant::now();
	let hidden = scorer.hidden(source, &panel.x)?;
	let original = scorer.forward(source, &hidden)?;
	let forward_seconds = start.elapsed().as_secs_f64();
	let mut rows = Vec::new();
	let mut training_logits = Vec::new();
	for (j, r) in panel.meta.records.iter().enumerate() {
		if panel.meta.hours[r.slot / 4].phase == "B" {
			rows.push(Sample {
				y: r.y,
				h: hidden[j * 7 * D..(j + 1) * 7 * D].to_vec(),
			});
			training_logits.push(original[j]);
		}
	}
	let fit = calibration::Fit::from_training(&rows, &training_logits)?;
	let mut candidates = vec![Candidate::new(source, &[0.; D], 0., 0., 0.)?];
	let mut planning_seconds = 0.;
	let mut gradient_seconds = 0.;
	for alpha in [0.5, 2., 8.] {
		for radius in [0.00258, 0.0258, 0.129, 0.4128, 2.] {
			let start = Instant::now();
			let (step, ridge) = fit.propose(alpha, radius)?;
			candidates.push(Candidate::new(source, &step, radius, alpha, ridge)?);
			planning_seconds += start.elapsed().as_secs_f64();
		}
	}
	for alpha in [0.5, 2., 8.] {
		for radius in [0.00258, 0.0258, 0.129, 0.4128, 2.] {
			let start = Instant::now();
			let step = fit.projected_gradient(alpha, radius, 4096)?;
			candidates.push(Candidate::new(source, &step, radius, alpha, 0.)?);
			gradient_seconds += start.elapsed().as_secs_f64();
		}
	}
	let mut logits = Vec::new();
	let mut candidate_images = Vec::new();
	for candidate in &candidates {
		let (z, bytes) = candidate.preview(source, |image| {
			Ok((scorer.forward(image, &hidden)?, image.to_vec()))
		})?;
		logits.push(z);
		candidate_images.push(bytes)
	}
	let mut arms = Vec::new();
	for (i, z) in logits.iter().enumerate() {
		let mut partition = Partition::from_scores(&panel, z, "neuron")?;
		partition.objective = ids.objective;
		let mut compiled = Compiled::compile_contract(partition.law(&panel)?, 0.1, ids.objective)?;
		compiled.initial_counts = partition.initial_counts(&panel);
		let c = replay::replay(&panel, &partition, Policy::Compiled(&compiled, false), "C")?;
		arms.push(Arm {
			id: if i == 0 {
				"original_neuron_joint".into()
			} else if i < 16 {
				format!("direct_{i:02}_neuron_joint")
			} else {
				format!("gradient_{:02}_neuron_joint", i - 15)
			},
			candidate: i,
			partition,
			compiled,
			c,
		});
	}
	for kind in ["drift", "unconditional"] {
		let mut partition = Partition::from_scores(&panel, &original, kind)?;
		partition.objective = ids.objective;
		let mut compiled = Compiled::compile_contract(partition.law(&panel)?, 0.1, ids.objective)?;
		compiled.initial_counts = partition.initial_counts(&panel);
		let c = replay::replay(&panel, &partition, Policy::Compiled(&compiled, false), "C")?;
		arms.push(Arm {
			id: format!("{kind}_joint"),
			candidate: 0,
			partition,
			compiled,
			c,
		});
	}
	// Selection sees C only. Ranking is declared before any F replay.
	let validation = arms
		.iter()
		.map(|a| a.c.worst_utility().min(a.c.worst_cash().unwrap_or(-1e6)))
		.collect::<Vec<_>>();
	let pick = replay::choose(&validation)?;
	let selected = &arms[pick];
	let selected_candidate = &candidates[selected.candidate];
	let complete_indices = arms
		.iter()
		.enumerate()
		.filter(|(_, a)| a.c.worst_cash().is_some())
		.map(|(i, _)| i)
		.collect::<Vec<_>>();
	let hia_c = if complete_indices.is_empty() {
		Value::Null
	} else {
		replay::screen(
			&complete_indices
				.iter()
				.map(|i| &arms[*i].c)
				.collect::<Vec<_>>(),
		)?
	};
	let mut summaries = Vec::new();
	let mut selected_pass = [false; 3];
	for (i, arm) in arms.iter().enumerate() {
		let mut evaluations = serde_json::Map::new();
		evaluations.insert("C".into(), arm.c.summary());
		for phase in ["B", "F", "F_later"] {
			let r = replay::replay(
				&panel,
				&arm.partition,
				Policy::Compiled(&arm.compiled, false),
				phase,
			)?;
			if i == pick {
				match phase {
					"F" => selected_pass[1] = r.strict(),
					"F_later" => selected_pass[2] = r.strict(),
					_ => {}
				}
			}
			evaluations.insert(phase.into(), r.summary());
		}
		if i == pick {
			selected_pass[0] = arm.c.strict()
		}
		summaries.push(json!({"id":arm.id,"candidate":arm.candidate,"partition":arm.partition.summary(),"validation_score":validation[i],"evaluations":evaluations}));
	}
	let mut controls = Vec::new();
	for name in [
		"raw_scorer_v8_action_mapping",
		"always_wait",
		"first_two_call",
		"first_two_put",
		"selected_without_credit",
		"selected_greedy",
	] {
		let mut values = serde_json::Map::new();
		for phase in ["B", "C", "F", "F_later"] {
			let policy = match name {
				"raw_scorer_v8_action_mapping" => Policy::V8(&original),
				"always_wait" => Policy::Fixed(0),
				"first_two_call" => Policy::Fixed(1),
				"first_two_put" => Policy::Fixed(-1),
				"selected_without_credit" => Policy::Compiled(&selected.compiled, true),
				_ => Policy::Greedy(&selected.compiled),
			};
			values.insert(
				phase.into(),
				replay::replay(&panel, &selected.partition, policy, phase)?.summary(),
			);
		}
		controls.push(json!({"id":name,"evaluations":values}));
	}
	let class_counts = fit.counts;
	let constant = class_counts
		.map(|n| ((n as f64 + 2.) / (class_counts.iter().sum::<usize>() as f64 + 14.)).ln());
	let const_logits = vec![constant; original.len()];
	let mut qualities = Vec::new();
	for (j, z) in logits.iter().enumerate() {
		let mut values = serde_json::Map::new();
		for phase in ["B", "C", "F", "F_later"] {
			values.insert(phase.into(), label_stats(&panel, z, phase));
		}
		qualities.push(json!({"candidate":j,"scores":values}));
	}
	let constant_stats = ["B", "C", "F", "F_later"]
		.into_iter()
		.map(|p| (p.to_string(), label_stats(&panel, &const_logits, p)))
		.collect::<serde_json::Map<_, _>>();
	let mut counterfactuals = Vec::new();
	for phase in ["C", "F", "F_later"] {
		counterfactuals.push(replay::counterfactual(
			&panel,
			&selected.partition,
			&selected.compiled,
			phase,
		)?);
	}
	let compiler = selected.compiled.export();
	let law = selected.compiled.model_json();
	let compiler_bytes = serde_json::to_vec(&compiler)?;
	let law_bytes = serde_json::to_vec(&law)?;
	let weights_sha = digest(&compiler_bytes);
	let law_sha = digest(&law_bytes);
	let action_roots = summaries[pick]["evaluations"].clone();
	let binding = json!({"schema":"hepta.wsp.neuron.receipt.v1","core_sources_sha256":implementation_sha256(),"scorer_output_kind":"raw","post_calibrator_executed":false,"upstream_scope":"frozen text encoder and LayerNorm are externally source-bound post-LayerNorm features","sources":ids,"settled_sha256":panel.meta.settled_sha256,"post_layernorm_sha256":panel.meta.x_sha256,"full_scorer_sha256":scorer.sha,"scorer_parts":scorer.parts,"candidate_sha256":selected_candidate.sha,"candidate_tape_sha256":digest(&selected_candidate.tape),"finite_law_sha256":law_sha,"compiled_relu_sha256":weights_sha,"partition":selected.partition.summary(),"validation_choice":pick,"actions_and_settlements":action_roots,"hia_kernels":serde_json::from_str::<Value>(include_str!("../hia/manifest.json"))?});
	let receipt_sha = digest(&serde_json::to_vec(&binding)?);
	let audit = json!({"binding":binding,"receipt_sha256":receipt_sha,"selected_model":law,"selected_compiled":compiler,"original_model":arms[0].compiled.model_json(),"original_compiled":arms[0].compiled.export(),"drift_model":arms[arms.len()-2].compiled.model_json(),"drift_compiled":arms[arms.len()-2].compiled.export(),"selected_tape_hex":selected_candidate.tape.iter().map(|b|format!("{b:02x}")).collect::<String>()});
	let report = json!({"schema":"hepta.wsp.neuron.result.v1","receipt_sha256":receipt_sha,"scorer_output_kind":"raw","label_quality_scope":"raw scorer only; source deployment calibration is not applied to candidate comparisons","post_calibrator_executed":false,"scope":"frozen post-LayerNorm encoder inputs, complete original scorer including hidden LoRA, F32 head recomputation, B-only law, causal two-right control","counts":{"rows":panel.meta.records.len(),"hours":panel.meta.hours.len(),"classes_B":class_counts},"timing_seconds":{"scorer":forward_seconds,"analytic_planning":planning_seconds,"projected_gradient_4096":gradient_seconds,"total":clock.elapsed().as_secs_f64()},"comparison":{"analytic":"bounded mean-contrast least squares solved in seven-dimensional dual","gradient":"4096 projected-gradient steps on the same B objective and radius","menu_per_method":15,"C_selection_only":true},"objective":ids.objective,"candidates":candidates.iter().map(Candidate::summary).collect::<Vec<_>>(),"frozen_policy_counterfactual_diagnostics":counterfactuals,"label_quality":qualities,"constant_quality":constant_stats,"arms":summaries,"controls":controls,"selection":{"phase":"C","criterion":"max min(delete-two-day cash, delete-two-day nested utility), worst of 12 stress scenarios, missing cash ineligible","chosen_index":pick,"chosen_id":selected.id,"strict_C_F_Flater":selected_pass,"promotable":false,"research_economic_gate_passed":selected_pass.iter().all(|x|*x),"promotion_blocker":"raw research candidate; complete deployment dependencies are not revalidated","candidate_restored":true,"source_modified":false},"hia_C":{"complete_indices":complete_indices,"screen":hia_c},"law_sha256":law_sha,"compiled_relu_sha256":weights_sha});
	let candidate_bytes = selected_candidate.preview(source, |image| Ok(image.to_vec()))?;
	Ok(Output {
		report,
		audit,
		source_logits: original,
		selected_logits: logits[selected.candidate].clone(),
		candidate_bytes,
		all_logits: logits,
		candidate_images,
	})
}
