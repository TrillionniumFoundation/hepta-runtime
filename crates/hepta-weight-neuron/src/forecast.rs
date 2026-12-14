// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Frozen source-v3 forecast evaluation. This module never fits a new profile.
//! Its caller must keep raw candidate planning separate from deployed output.
use crate::{model::digest, panel::hash_text};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, value::RawValue, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA: &str = "heptatrader.laya-price-calibration.v3";
pub const OUTPUT: &str = "FROZEN_SAME_PRICE_TRAIN_ROWS_CENTERED_BRIER_V3";
const CHILD: &str = "ACTUAL_FINAL_CHILD_PRICE_TRAINING_FORWARD_PASSES";
const PARENT: &str = "ACTUAL_FROZEN_PARENT_SAME_PRICE_TRAINING_FORWARD_PASSES";

/// CPython 3.14.4's Neumaier accumulation, including its final correction rule.
/// The original deployment uses Python float probabilities and this sum order.
pub fn python_sum(values: impl IntoIterator<Item = f64>) -> f64 {
	let (mut hi, mut lo) = (0_f64, 0_f64);
	for x in values {
		let t = hi + x;
		lo += if hi.abs() >= x.abs() {
			(hi - t) + x
		} else {
			(x - t) + hi
		};
		hi = t;
	}
	if lo != 0. && lo.is_finite() {
		hi + lo
	} else {
		hi
	}
}

/// Sort structure while retaining original numeric spellings. Canonical profile
/// files and the source candidate metadata share the original Python spellings;
/// silently reserializing F64 with another language would change their digests.
fn canonical(raw: &RawValue) -> Result<String> {
	let s = raw.get();
	match s.as_bytes().first() {
		Some(b'{') => {
			let values: BTreeMap<String, Box<RawValue>> = serde_json::from_str(s)?;
			canonical_fields(&values, None)
		}
		Some(b'[') => {
			let values: Vec<Box<RawValue>> = serde_json::from_str(s)?;
			Ok(format!(
				"[{}]",
				values
					.iter()
					.map(|v| canonical(v))
					.collect::<Result<Vec<_>>>()?
					.join(",")
			))
		}
		Some(b'"') => Ok(serde_json::to_string(&serde_json::from_str::<String>(s)?)?),
		_ => {
			let _: Value = serde_json::from_str(s)?;
			Ok(s.into())
		}
	}
}
fn canonical_fields(
	values: &BTreeMap<String, Box<RawValue>>,
	omit: Option<&str>,
) -> Result<String> {
	let mut fields = Vec::new();
	for (key, value) in values {
		if Some(key.as_str()) != omit {
			fields.push(format!(
				"{}:{}",
				serde_json::to_string(key)?,
				canonical(value)?
			));
		}
	}
	Ok(format!("{{{}}}", fields.join(",")))
}
fn expected_spec(parent: bool) -> Value {
	json!({
		"method":if parent {"LAPLACE_TRAIN_PRIOR_PLUS_CENTERED_RAW_PARENT"} else {"LAPLACE_TRAIN_PRIOR_PLUS_CENTERED_RAW_CHILD"},
		"fit_population":"SAME_UNIQUE_PRICE_TRAINING_ROWS_AS_CHILD_AND_BASELINES",
		"loss":"MEAN_MULTICLASS_BRIER",
		"optimizer":"FLOAT64_CLOSED_FORM_BOUNDED_QUADRATIC_MINIMUM",
		"centering":if parent {"NORMALIZED_FROZEN_PARENT_TRAINING_PROBABILITY_MEAN"} else {"NORMALIZED_FINAL_CHILD_TRAINING_PROBABILITY_MEAN"},
		"model_weight_upper_bound":"MIN_ONE_AND_PRIOR_OVER_POSITIVE_TRAINING_MEAN",
		"simplex_bound_roundoff":"NEXTAFTER_TOWARD_ZERO_MAX_8_ONLY_IF_NEGATIVE_INTERCEPT",
		"constant_training_probabilities":"EXACT_FIRST_ROW_MEAN_ZERO_COVARIANCE_AND_VARIANCE",
		"constant_training_labels":"EXACT_ZERO_COVARIANCE_WITH_REAL_VARIANCE_RETAINED",
		"zero_denominator_model_weight":0.0,
		"laplace_pseudocount_per_class":1.0,
		"raw_probability_handling":"NORMALIZE_ROUNDOFF_ONLY_NO_FLOOR",
		"output_probability_handling":"NONNEGATIVE_INTERCEPT_NO_CLIP_NORMALIZE_ROUNDOFF",
		"zero_weight_output":"EXACT_REQUIRED_TRAIN_PRIOR",
		"checkpoint_selection":"FIXED_SOLUTION_NO_FUTURE_SELECTION"
	})
}
fn number(v: &Value, key: &str) -> Result<f64> {
	let n = v[key]
		.as_f64()
		.with_context(|| format!("v3 finite number: {key}"))?;
	ensure!(n.is_finite(), "v3 nonfinite number: {key}");
	Ok(n)
}
fn seven(v: &Value) -> Result<[f64; 7]> {
	let rows = v.as_array().context("v3 seven probabilities")?;
	ensure!(rows.len() == 7, "v3 seven classes required");
	let mut out = [0.; 7];
	for (x, v) in out.iter_mut().zip(rows) {
		*x = v.as_f64().context("v3 probability type")?;
		ensure!(
			x.is_finite() && (0. ..=1.).contains(x),
			"v3 probability range"
		);
	}
	Ok(out)
}
fn normalized(p: [f64; 7]) -> Result<[f64; 7]> {
	ensure!(
		p.iter().all(|x| x.is_finite() && (0. ..=1.).contains(x)),
		"v3 raw probability range"
	);
	let total = python_sum(p);
	ensure!((total - 1.).abs() <= 1e-5, "v3 raw probability mass");
	Ok(p.map(|x| x / total))
}
fn maximum_weight(prior: &[f64; 7], mean: &[f64; 7]) -> Result<f64> {
	let mut bound = 1_f64;
	for (&p, &m) in prior.iter().zip(mean) {
		if m > p {
			bound = bound.min(p / m);
		}
	}
	for _ in 0..8 {
		if prior.iter().zip(mean).all(|(&p, &m)| p - bound * m >= 0.) {
			return Ok(bound);
		}
		bound = bound.next_down();
	}
	bail!("v3 simplex bound roundoff")
}

pub struct V3Profile {
	value: Value,
	canonical: String,
	pub payload_sha256: String,
	pub canonical_sha256: String,
	pub profile_id: String,
	pub adapter_sha256: String,
	pub training_rows: usize,
	pub weight: f64,
	prior: [f64; 7],
	mean: [f64; 7],
}
impl V3Profile {
	pub fn parse(bytes: &[u8], source_adapter: &str) -> Result<Self> {
		ensure!(
			bytes.len() <= 65_536 && hash_text(source_adapter),
			"v3 source/profile size or identity"
		);
		let raw: Box<RawValue> = serde_json::from_slice(bytes)?;
		let fields: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(bytes)?;
		let value: Value = serde_json::from_slice(bytes)?;
		ensure!(
			value["schema"] == SCHEMA && value["output_profile"] == OUTPUT,
			"v3 schema/output contract"
		);
		let scope = value["raw_logits_scope"]
			.as_str()
			.context("v3 raw logits scope")?;
		ensure!(
			[CHILD, PARENT].contains(&scope) && value["fit_spec"] == expected_spec(scope == PARENT),
			"v3 fit specification"
		);
		ensure!(
			value["calibration_is_train_only"] == true
				&& value["future_value_proven"] == false
				&& value["additional_independent_training_rows"] == 0
				&& value["model_or_trading_authority"] == false,
			"v3 authority contract"
		);
		for key in [
			"parent_id",
			"adapter_sha256",
			"training_row_ids_digest",
			"price_baseline_profile_id",
			"raw_probability_receipt_digest",
			"profile_id",
		] {
			ensure!(
				value[key].as_str().is_some_and(hash_text),
				"v3 context digest: {key}"
			);
		}
		ensure!(
			value["adapter_sha256"] == source_adapter,
			"v3 source adapter binding differs; edited weights require their own profile"
		);
		let n = value["training_rows"]
			.as_u64()
			.context("v3 integer training row count")?;
		ensure!(
			(16..=32).contains(&n),
			"v3 production training row contract remains 16..32"
		);
		ensure!(
			value["training_cutoff_ms"].as_u64().is_some(),
			"v3 training cutoff"
		);
		let counts = value["real_target_class_counts"]
			.as_array()
			.context("v3 class counts")?;
		ensure!(counts.len() == 7, "v3 class count width");
		let counts = counts
			.iter()
			.map(|x| {
				x.as_u64()
					.filter(|v| *v <= n)
					.context("v3 integer class count")
			})
			.collect::<Result<Vec<_>>>()?;
		ensure!(
			counts.iter().sum::<u64>() == n,
			"v3 count population mismatch"
		);
		let prior = seven(&value["train_prior_probs"])?;
		ensure!(
			prior
				.iter()
				.zip(&counts)
				.all(|(&p, &k)| p == (k + 1) as f64 / (n + 7) as f64),
			"v3 original Laplace prior changed"
		);
		let mean = seven(&value["mean_training_raw_probs"])?;
		ensure!(
			(python_sum(mean) - 1.).abs() <= 1e-12,
			"v3 training mean mass"
		);
		let a = number(&value, "quadratic_numerator")?;
		let b = number(&value, "quadratic_denominator")?;
		let weight = number(&value, "model_weight")?;
		let maximum = number(&value, "model_weight_max")?;
		ensure!(
			b >= 0. && 0. <= weight && weight <= maximum && maximum <= 1.,
			"v3 quadratic parameter bounds"
		);
		ensure!(
			maximum == maximum_weight(&prior, &mean)?,
			"v3 simplex bound changed"
		);
		let expected = if b > 0. {
			(a / b).max(0.).min(maximum)
		} else {
			0.
		};
		ensure!(
			weight == expected && (b != 0. || a == 0.),
			"v3 frozen quadratic solution changed"
		);
		ensure!(
			counts.iter().filter(|&&x| x > 0).count() != 1 || a == 0.,
			"v3 constant-label covariance"
		);
		let profile_id = value["profile_id"]
			.as_str()
			.context("v3 profile ID")?
			.to_string();
		ensure!(
			digest(canonical_fields(&fields, Some("profile_id"))?.as_bytes()) == profile_id,
			"v3 canonical profile identity; retain original numeric spellings"
		);
		let canonical = canonical(&raw)?;
		Ok(Self {
			value,
			canonical_sha256: digest(canonical.as_bytes()),
			canonical,
			payload_sha256: digest(bytes),
			profile_id,
			adapter_sha256: source_adapter.into(),
			training_rows: n as usize,
			weight,
			prior,
			mean,
		})
	}
	pub fn bind_metadata(&self, bytes: &[u8]) -> Result<Value> {
		ensure!(bytes.len() <= 2 * 1024 * 1024, "v3 metadata size");
		let raw: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(bytes)?;
		let value: Value = serde_json::from_slice(bytes)?;
		ensure!(
			value["price_output_profile"] == OUTPUT,
			"v3 metadata output profile"
		);
		ensure!(
			canonical(
				raw.get("price_calibration")
					.context("v3 metadata profile")?
			)? == self.canonical,
			"v3 metadata/profile payload disagreement"
		);
		ensure!(
			value["trained_until_ms"] == self.value["training_cutoff_ms"],
			"v3 training cutoff binding"
		);
		let receipts: Vec<BTreeMap<String, Box<RawValue>>> = serde_json::from_str(
			raw.get("final_price_raw_forward_receipts")
				.context("v3 training receipts")?
				.get(),
		)?;
		ensure!(
			receipts.len() == self.training_rows,
			"v3 original training receipt population"
		);
		let mut ids = BTreeSet::new();
		let mut rows = Vec::new();
		let mut counts = [0_u64; 7];
		for receipt in receipts {
			let id: String = serde_json::from_str(
				receipt
					.get("training_row_id")
					.context("v3 training row identity")?
					.get(),
			)?;
			ensure!(
				hash_text(&id) && ids.insert(id.clone()),
				"v3 duplicate/invalid training row identity"
			);
			let target: usize = serde_json::from_str(
				receipt
					.get("target_class")
					.context("v3 training target")?
					.get(),
			)?;
			ensure!(target < 7, "v3 training target range");
			counts[target] += 1;
			let probabilities = receipt
				.get("raw_probs")
				.context("v3 original raw receipt")?;
			let _: [f64; 7] =
				normalized(seven(&serde_json::from_str::<Value>(probabilities.get())?)?)?;
			rows.push(format!(
				"{{\"raw_probs\":{},\"row_id\":{}}}",
				canonical(probabilities)?,
				serde_json::to_string(&id)?
			));
		}
		ensure!(
			json!(counts) == self.value["real_target_class_counts"],
			"v3 receipt labels/counts disagree"
		);
		ensure!(
			digest(serde_json::to_vec(&ids)?.as_slice()) == self.value["training_row_ids_digest"],
			"v3 training row digest differs"
		);
		ensure!(
			digest(format!("[{}]", rows.join(",")).as_bytes())
				== self.value["raw_probability_receipt_digest"],
			"v3 original raw probability receipt digest differs"
		);
		Ok(
			json!({"schema":"hepta.weight.forecast-source-dependency.v1","metadata_sha256":digest(bytes),
			"profile_payload_sha256":self.payload_sha256,"profile_canonical_sha256":self.canonical_sha256,
			"profile_id":self.profile_id,"source_adapter_sha256":self.adapter_sha256,
			"training_rows":self.training_rows,"training_cutoff_ms":self.value["training_cutoff_ms"],
			"training_row_ids_digest":self.value["training_row_ids_digest"],
			"raw_probability_receipt_digest":self.value["raw_probability_receipt_digest"],
			"source_receipt_identity_verified":true,"profile_refitted":false,"original_fit_recomputed":false,
			"production_eligible":false}),
		)
	}
	pub fn apply(&self, probabilities: [f64; 7], adapter: &str) -> Result<[f64; 7]> {
		ensure!(
			adapter == self.adapter_sha256,
			"stale v3 profile cannot be inherited by edited adapter"
		);
		let p = normalized(probabilities)?;
		if self.weight == 0. {
			return Ok(self.prior);
		}
		let mut values = [0.; 7];
		for j in 0..7 {
			values[j] = self.prior[j] - self.weight * self.mean[j] + self.weight * p[j];
		}
		let total = python_sum(values);
		ensure!(
			values.iter().all(|x| x.is_finite() && *x >= 0.) && (total - 1.).abs() <= 1e-5,
			"v3 output probability mass or sign; no clipping"
		);
		Ok(values.map(|x| x / total))
	}
	pub fn evaluate_source(
		&self,
		panel: &crate::panel::Panel,
		logits: &[[f64; 7]],
		adapter: &str,
	) -> Result<Value> {
		ensure!(
			logits.len() == panel.meta.records.len(),
			"v3 source row count"
		);
		let raw = logits
			.iter()
			.map(|z| softmax_f32(*z))
			.collect::<Result<Vec<_>>>()?;
		let calibrated = raw
			.iter()
			.map(|p| self.apply(*p, adapter))
			.collect::<Result<Vec<_>>>()?;
		let original = crate::law::Partition::from_scores(panel, logits, "neuron")?;
		let direction = calibrated
			.iter()
			.map(|p| {
				p.iter()
					.zip(crate::law::MARKERS)
					.map(|(x, m)| x * m)
					.sum::<f64>()
			})
			.collect::<Vec<_>>();
		let mut b = panel
			.meta
			.records
			.iter()
			.enumerate()
			.filter(|(_, r)| panel.meta.hours[r.slot / 4].phase == "B")
			.map(|(j, _)| direction[j])
			.collect::<Vec<_>>();
		ensure!(!b.is_empty(), "v3 B partition population");
		b.sort_by(f64::total_cmp);
		let n = b.len();
		let threshold = if n.is_multiple_of(2) {
			0.5 * (b[n / 2 - 1] + b[n / 2])
		} else {
			b[n / 2]
		};
		let mut phases = serde_json::Map::new();
		for phase in ["B", "C", "F", "F_later"] {
			let flips = panel
				.meta
				.records
				.iter()
				.enumerate()
				.filter(|(_, r)| panel.selected(r.slot / 4, phase))
				.filter(|(j, r)| (direction[*j] > threshold) != (original.cells[r.slot] >= 2))
				.count();
			phases.insert(phase.into(),json!({"raw_f32":quality(panel,&raw,phase),"deployed_v3":quality(panel,&calibrated,phase),"direction_partition_flips_from_frozen_raw_planner":flips}));
		}
		Ok(
			json!({"schema":"hepta.weight.source-forecast-evaluation.v1","scorer_output_kind":"deployed_v8",
			"source_adapter_sha256":adapter,"profile_id":self.profile_id,"profile_canonical_sha256":self.canonical_sha256,
			"profile_payload_sha256":self.payload_sha256,"model_weight":self.weight,"training_rows":self.training_rows,
			"arithmetic":"native F32 scorer/softmax; source-v3 F64 affine map and CPython-3.14 compensated sum; no clipping",
			"same_probability_parity_requires_independent_reference":true,"source_profile_refitted":false,
			"upstream_scope":"pinned post-LayerNorm encoder cache","planning_menu_changed":false,
			"candidate_profiles_inherited":false,"production_eligible":false,"evaluations":phases}),
		)
	}
}

fn quality(panel: &crate::panel::Panel, rows: &[[f64; 7]], phase: &str) -> Value {
	let (mut inputs, mut labels, mut hits, mut infinite, mut loss, mut brier) =
		(0_usize, 0_usize, 0_usize, 0_usize, 0_f64, 0_f64);
	let mut predicted = [0_usize; 7];
	let mut days = BTreeMap::<usize, (usize, f64, usize)>::new();
	for (r, p) in panel.meta.records.iter().zip(rows) {
		if !panel.selected(r.slot / 4, phase) {
			continue;
		}
		inputs += 1;
		let mut choice = 0;
		for k in 1..7 {
			if p[k] > p[choice] {
				choice = k;
			}
		}
		predicted[choice] += 1;
		if r.y < 0 {
			continue;
		}
		labels += 1;
		let target = r.y as usize;
		hits += usize::from(choice == target);
		let l = if p[target] > 0. {
			-p[target].ln()
		} else {
			f64::INFINITY
		};
		let entry = days.entry(panel.meta.hours[r.slot / 4].day).or_default();
		entry.0 += 1;
		if l.is_finite() {
			loss += l;
			entry.1 += l;
		} else {
			infinite += 1;
			entry.2 += 1;
		}
		brier += p
			.iter()
			.enumerate()
			.map(|(k, x)| (x - f64::from(k == target)).powi(2))
			.sum::<f64>();
	}
	json!({"input_rows":inputs,"labels":labels,"hits":hits,"prediction_counts_all_inputs":predicted,
		"nll":if labels>0&&infinite==0{Some(loss/labels as f64)}else{None},"infinite_label_losses":infinite,
		"day_nll":if !days.is_empty()&&infinite==0{Some(days.values().map(|x|x.1/x.0 as f64).sum::<f64>()/days.len()as f64)}else{None},
		"brier":if labels>0{Some(brier/labels as f64)}else{None},"argmax_tie":"first_class"})
}

/// Explicit native F32 softmax. Reduction/exp may differ from a PyTorch kernel;
/// its measured difference is separate from exact same-probability v3 parity.
pub fn softmax_f32(logits: [f64; 7]) -> Result<[f64; 7]> {
	ensure!(
		logits.iter().all(|x| x.is_finite() && x.abs() < 4096.),
		"source scorer logit range"
	);
	let z = logits.map(|x| x as f32);
	let maximum = z.iter().copied().fold(f32::NEG_INFINITY, f32::max);
	let p = z.map(|x| (x - maximum).exp());
	let total = p.iter().sum::<f32>();
	Ok(p.map(|x| f64::from(x / total)))
}

#[cfg(test)]
#[path = "forecast_tests.rs"]
mod tests;
