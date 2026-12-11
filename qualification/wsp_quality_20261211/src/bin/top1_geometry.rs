//! Conditional four-day fixed-panel top-1 qualification. No training,
//! scheduler, order, installation, or independent approval path.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hepta_runtime::weight_laya_basis::top1_geometry::*;
use hepta_runtime::weight_owner::*;
use serde_json::{json, Value};
use std::{collections::BTreeMap, io, path::Path};

const MANIFEST: &str = "09c141dbb60c7c6805a9689745feaee08810d5b2d1f083f918d87347bf5b3042";
const RAW_MANIFEST: &str = "dfdfe34b1bb38ad227d1f36cb50fc38c5ce0e9930edcb51b8d8ff856ab8f8c11";
const BASE: &str = "9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204";
const PARENT: &str = "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73";
const PER_ROW: usize = 7 * 4;

type Files = BTreeMap<String, Vec<u8>>;
fn as_json(bytes: &[u8]) -> Value {
	serde_json::from_slice(bytes).unwrap()
}
fn load(root: &Path, digest: &str) -> Result<Files> {
	let raw = std::fs::read(root.join("manifest.json"))?;
	assert_eq!(sha256(&raw), digest);
	let manifest = as_json(&raw);
	let mut files = Files::new();
	for (name, hash) in manifest.as_object().unwrap() {
		let bytes = std::fs::read(root.join(name))?;
		assert_eq!(hash.as_str().unwrap(), sha256(&bytes));
		files.insert(name.clone(), bytes);
	}
	Ok(files)
}

fn audit_labels_and_score_bytes(files: &Files, archive: &Files) -> Result<Value> {
	let rows = as_json(&files["rows.json"]);
	let logits = &files["panel_logits.f32"];
	assert_eq!(logits.len(), 90 * PER_ROW);
	assert_eq!(files["panel_current_hidden.f32"].len(), 90 * PER_ROW * 768);
	assert_eq!(rows.as_array().unwrap().len(), 58);
	let mut cursor = 0;
	let mut labeled_by_day = BTreeMap::new();
	for (day, count) in [
		(20261210u32, 27),
		(20261207, 8),
		(20261208, 8),
		(20261209, 15),
	] {
		let file = |name: &str| as_json(&archive[&format!("{day}/{name}.json")]);
		let inputs = file("inputs");
		let labels = file("labels");
		let predictions = file("predictions");
		let protocol = file("protocol");
		let seal = file("prediction_freeze");
		let receipt = file("outcome_receipt");
		assert_eq!(
			sha256(&archive[&format!("{day}/labels.json")]),
			receipt["labels_sha256"]
		);
		assert_eq!(
			sha256(&archive[&format!("{day}/predictions.json")]),
			seal["prediction_sha256"]
		);
		assert_eq!(
			sha256(&archive[&format!("{day}/inputs.json")]),
			seal["input_sha256"]
		);
		assert_eq!(protocol["models"]["base"], BASE);
		assert_eq!(protocol["models"]["parent"], PARENT);
		let arms = predictions["arms"].as_array().unwrap();
		let p = arms.iter().position(|name| name == "000").unwrap();
		assert_eq!(arms.len(), 20);
		let start = p * 9 * 4;
		assert_eq!(inputs["rows"].as_array().unwrap().len(), count);
		let mut labeled = 0;
		for j in 0..count {
			let slot = inputs["rows"][j]["slot"].as_u64().unwrap() as usize;
			let label = &labels[slot]["primary_operational_class"];
			assert_eq!(labels[slot]["slot"], slot);
			assert_eq!(inputs["slots"][slot]["index"], j);
			assert_eq!(predictions["input_slots"][j], slot);
			assert_eq!(rows[cursor], json!({"day":day,"slot":slot,"label":label}));
			let raw = STANDARD
				.decode(predictions["rows"][j][1].as_str().unwrap())
				.map_err(io::Error::other)?;
			assert_eq!(raw.len(), arms.len() * 9 * 4);
			let pos = (32 + cursor) * PER_ROW;
			assert_eq!(&raw[start..start + PER_ROW], &logits[pos..pos + PER_ROW]);
			cursor += 1;
			labeled += usize::from(!label.is_null());
		}
		assert_eq!(
			labeled,
			labels
				.as_array()
				.unwrap()
				.iter()
				.filter(|r| r.get("primary_operational_class").is_some())
				.count()
		);
		labeled_by_day.insert(day, labeled);
	}
	assert_eq!(cursor, 58);
	Ok(json!(labeled_by_day))
}

fn study_plan(data: &Top1Inputs<'_>, contract: ScoreContract) -> FrozenTop1Plan {
	FrozenTop1Plan {
		predecessor: data.parent.snapshot.clone(),
		study_sha256: MANIFEST.to_owned(),
		goal: ResearchGoal::StrictIncreaseFixedTop1Count,
		family: EditFamily::FrozenHiddenAndBFinalAOnly,
		arithmetic: contract,
		effective_radius_micros: 4_200_000,
		protected_score_drift_micros: 1,
		ordered_labels_sha256: sha256(data.ordered_labels_json),
		hidden_sha256: sha256(data.hidden_f32_le),
		logits_sha256: sha256(data.logits_f32_le),
		guard_hidden_sha256: sha256(data.guard_hidden_f32_le),
		guard_logits_sha256: sha256(data.guard_logits_f32_le),
		proposed_duals_sha256: sha256(data.proposed_duals_json),
	}
}

fn main() -> Result<()> {
	let args: Vec<_> = std::env::args_os().skip(1).collect();
	if args.len() != 3 {
		return Err(io::Error::other(
			"usage: top1_geometry GEOMETRY_DIR RAW_ROW_DIR PARENT.safetensors",
		));
	}
	let files = load(Path::new(&args[0]), MANIFEST)?;
	let archive = load(Path::new(&args[1]), RAW_MANIFEST)?;
	let bytes = std::fs::read(&args[2])?;
	assert_eq!(sha256(&bytes), PARENT);
	assert_eq!(files.len(), 10);
	assert_eq!(archive.len(), 38);
	let panel = as_json(&files["panel_protocol.json"]);
	let guards = as_json(&files["guard_protocol.json"]);
	for protocol in [&panel, &guards] {
		assert_eq!(protocol["base_sha256"], BASE);
		assert_eq!(protocol["parent_sha256"], PARENT);
		assert_eq!(protocol["hidden_shape_per_state"], json!([7, 768]));
		assert_eq!(protocol["only_modifiable_byte_range"], json!([6496, 9568]));
	}
	assert_eq!(
		panel["first_current_hidden_sha256"],
		sha256(&files["guard_current_hidden.f32"])
	);
	assert_eq!(
		as_json(&files["provenance.json"])["raw_manifest"],
		RAW_MANIFEST
	);
	let by_day = audit_labels_and_score_bytes(&files, &archive)?;
	let binding = WeightBinding {
		model: PARENT.into(),
		frozen_base: BASE.into(),
		encoder: sha256(&files["panel_protocol.json"]),
		state_schema: RAW_MANIFEST.into(),
		decoder: sha256(&files["guard_protocol.json"]),
		objective: sha256(PROFILE.as_bytes()),
	};
	let dir = tempfile::tempdir()?;
	let owner = IsolatedWeightOwner::initialize(&dir.path().join("owner"), &bytes, binding)?;
	let parent = owner.snapshot()?;
	let inputs = Top1Inputs {
		parent: &parent,
		ordered_labels_json: &files["rows.json"],
		hidden_f32_le: &files["panel_current_hidden.f32"][32 * PER_ROW * 768..],
		logits_f32_le: &files["panel_logits.f32"][32 * PER_ROW..],
		guard_hidden_f32_le: &files["guard_current_hidden.f32"],
		guard_logits_f32_le: &files["guard_logits.f32"],
		proposed_duals_json: &files["duals.json"],
	};
	let mut reports = Vec::new();
	for contract in [
		ScoreContract::ExactAffineDelta,
		ScoreContract::DeclaredIeeeF32,
	] {
		let plan = study_plan(&inputs, contract);
		let report = verify_fixed_top1(&plan, &inputs)?;
		assert_eq!(
			report.conclusion,
			Conclusion::StrictTop1IncreaseImpossibleUnderPlan
		);
		assert_eq!(
			(report.panel_rows, report.labeled, report.correct),
			(58, 52, 3)
		);
		assert_eq!(
			(report.pair_count, report.errors_proved_uncorrectable),
			(348, 49)
		);
		reports.push(report);
	}
	assert_eq!(owner.snapshot()?, parent);
	println!(
		"{}",
		serde_json::to_string_pretty(&json!({
			"schema":"hepta.wsp.conditional-top1.geometry.v1","manifest_sha256":MANIFEST,
			"row_manifest_sha256":RAW_MANIFEST,"parent_sha256":PARENT,"frozen_base_sha256":BASE,
			"verified_labels_by_day":by_day,"reports":reports,"physical_backend_attested":false,
			"scheduler_invoked":false,"utility_eligibility_inferred":false,"model_changed":false
		}))
		.unwrap()
	);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	struct Synthetic {
		parent: PinnedWeightSnapshot,
		h: Vec<u8>,
		z: Vec<u8>,
		g: Vec<u8>,
		gz: Vec<u8>,
		labels: Vec<u8>,
		proof: Vec<u8>,
	}
	impl Synthetic {
		fn inputs(&self) -> Top1Inputs<'_> {
			Top1Inputs {
				parent: &self.parent,
				ordered_labels_json: &self.labels,
				hidden_f32_le: &self.h,
				logits_f32_le: &self.z,
				guard_hidden_f32_le: &self.g,
				guard_logits_f32_le: &self.gz,
				proposed_duals_json: &self.proof,
			}
		}
	}
	fn synthetic(lambda: i64) -> Synthetic {
		let tensor = |a: usize, b: usize, s: usize, e: usize| json!({"dtype":"F32","shape":[a,b],"data_offsets":[s,e]});
		let header = serde_json::to_vec(&json!({
			"model.scorer.1.A":tensor(2,768,0,6144),"model.scorer.1.B":tensor(4,2,6144,6176),
			"model.scorer.3.A":tensor(1,768,6176,9248),"model.scorer.3.B":tensor(1,1,9248,9252)
		}))
		.unwrap();
		let mut model = (header.len() as u64).to_le_bytes().to_vec();
		model.extend(header);
		model.resize(model.len() + 9248, 0);
		model.extend(0.00095f32.to_le_bytes());
		let binding = WeightBinding {
			model: sha256(&model),
			frozen_base: sha256(b"base"),
			encoder: sha256(b"encoder"),
			state_schema: sha256(b"schema"),
			decoder: sha256(b"decoder"),
			objective: sha256(PROFILE.as_bytes()),
		};
		let parent = PinnedWeightSnapshot {
			snapshot: WeightSnapshot {
				binding,
				epoch: 1,
				previous: None,
				transition: sha256(b"genesis"),
			},
			model,
		};
		let mut h = vec![0; 7 * 768 * 4];
		let mut z = vec![0; 7 * 4];
		let mut g = vec![0; 14 * 768 * 4];
		z[0..4].copy_from_slice(&0.5f32.to_le_bytes());
		h[3072..3076].copy_from_slice(&0.25f32.to_le_bytes());
		g[0..4].copy_from_slice(&0.25f32.to_le_bytes());
		let duals: Vec<_> = (1..=6)
			.map(|j| {
				let mut l = [0i64; 14];
				if j == 1 {
					l[0] = lambda;
				}
				(0, j, l)
			})
			.collect();
		let proof = serde_json::to_vec(&json!({"denominator":1u64<<36,"duals":duals})).unwrap();
		let labels = serde_json::to_vec(&json!([{"day":20261210,"slot":0,"label":1}])).unwrap();
		Synthetic {
			parent,
			h,
			z,
			g,
			gz: vec![0; 14 * 4],
			labels,
			proof,
		}
	}
	#[test]
	fn a_useful_signed_dual_can_close_a_gap_that_the_zero_proposal_cannot() {
		for (lambda, expected) in [
			(0, Conclusion::Inconclusive),
			(
				1i64 << 36,
				Conclusion::StrictTop1IncreaseImpossibleUnderPlan,
			),
		] {
			let sample = synthetic(lambda);
			let data = sample.inputs();
			let plan = study_plan(&data, ScoreContract::DeclaredIeeeF32);
			let report = verify_fixed_top1(&plan, &data).unwrap();
			assert_eq!(report.conclusion, expected);
		}
		let mut sample = synthetic(-(1i64 << 36));
		sample.g[..4].copy_from_slice(&(-0.25f32).to_le_bytes());
		let data = sample.inputs();
		let report =
			verify_fixed_top1(&study_plan(&data, ScoreContract::DeclaredIeeeF32), &data).unwrap();
		assert_eq!(report.errors_proved_uncorrectable, 1);
	}
	#[test]
	fn non_strict_margin_cannot_prove_impossibility() {
		// gap = 0.5 and 500000 * 1e-6 = 0.5 with zero residual.
		let mut sample = synthetic(500_000i64 << 36);
		sample.g.fill(0);
		sample.h.fill(0);
		let data = sample.inputs();
		let report =
			verify_fixed_top1(&study_plan(&data, ScoreContract::ExactAffineDelta), &data).unwrap();
		assert_eq!(report.conclusion, Conclusion::Inconclusive);
		assert_eq!(report.errors_proved_uncorrectable, 0);
	}

	#[test]
	fn other_objectives_unverified_arithmetic_and_cross_model_reuse_fail() {
		let sample = synthetic(1i64 << 36);
		let data = sample.inputs();
		for m in 0..8 {
			let mut plan = study_plan(&data, ScoreContract::DeclaredIeeeF32);
			match m {
				0 => plan.goal = ResearchGoal::UtilityOrOther,
				1 => plan.family = EditFamily::Other,
				2 => plan.arithmetic = ScoreContract::Unverified,
				3 => plan.predecessor.binding.frozen_base = sha256(b"different base"),
				4 => plan.predecessor.epoch += 1,
				5 => plan.ordered_labels_sha256 = sha256(b"other labels"),
				6 => plan.effective_radius_micros += 1,
				7 => plan.protected_score_drift_micros += 1,
				_ => unreachable!(),
			}
			assert!(verify_fixed_top1(&plan, &data).is_err());
		}
	}
	#[test]
	fn invalid_numeric_inputs_or_duplicate_proposals_fail_even_if_rehashed() {
		for m in 0..7 {
			let mut sample = synthetic(1i64 << 36);
			match m {
				0 => sample.h[4..8].copy_from_slice(&f32::NAN.to_le_bytes()),
				1 => sample.gz[4..8].copy_from_slice(&6.0f32.to_le_bytes()),
				2 => sample.g[4..8].copy_from_slice(&77.0f32.to_le_bytes()),
				3 => sample.z[4..8].copy_from_slice(&0.5f32.to_le_bytes()),
				4 => {
					let mut p = as_json(&sample.proof);
					p["duals"][1][1] = json!(1);
					sample.proof = serde_json::to_vec(&p).unwrap();
				}
				5 => {
					let mut p = as_json(&sample.proof);
					p["denominator"] = json!(1);
					sample.proof = serde_json::to_vec(&p).unwrap();
				}
				6 => {
					sample.g.pop();
				}
				_ => unreachable!(),
			}
			let data = sample.inputs();
			let plan = study_plan(&data, ScoreContract::DeclaredIeeeF32);
			assert!(verify_fixed_top1(&plan, &data).is_err());
		}
	}
}
