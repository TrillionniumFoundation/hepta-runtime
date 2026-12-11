//! Reader for the hash-pinned historical negative fixture only.
//! Assert every published source association before feeding the row engine.
use super::{
	json, number, sha256, text, BTreeMap, ObservedQualityPanel, Path, Result, Value, BASE_SHA,
	PARENT_SHA, SOURCE_SHA,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hepta_runtime::weight_quality_rows::*;
use std::io;

const MANIFEST: &str = "dfdfe34b1bb38ad227d1f36cb50fc38c5ce0e9930edcb51b8d8ff856ab8f8c11";

pub struct Files {
	content: BTreeMap<String, Value>,
	pins: Value,
}

fn index(v: &Value) -> usize {
	v.as_u64().unwrap().try_into().unwrap()
}

impl Files {
	pub fn read(root: &Path) -> Result<Self> {
		let bytes = std::fs::read(root.join("manifest.json"))?;
		assert_eq!(sha256(&bytes), MANIFEST);
		let pins: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
		let mut content = BTreeMap::new();
		let entries = pins.as_object().unwrap();
		assert_eq!(entries.len(), 38);
		for (name, hash) in entries {
			let bytes = std::fs::read(root.join(name))?;
			assert_eq!(sha256(&bytes), text(hash));
			content.insert(
				name.clone(),
				serde_json::from_slice(&bytes).map_err(io::Error::other)?,
			);
		}
		assert_eq!(pins["real_evaluations.json"], SOURCE_SHA);
		assert_eq!(
			pins["frozen_fit_inputs.json"],
			"9da86cfb29d041948a8d0c2fd2e12a99257725ce94925e6ee3590721ca615030"
		);
		Ok(Self { content, pins })
	}
	pub fn program(&self, builder: &Value) -> String {
		super::digest(&json!([
			PROFILE,
			MANIFEST,
			builder,
			sha256(include_bytes!("row_fixture.rs")),
			sha256(include_bytes!("main.rs")),
			sha256(include_bytes!("../../../src/weight_quality_rows.rs"))
		]))
	}
}

fn unpack(record: &Value, arm: &str) -> Vec<RawLogits> {
	let names = record["arms"].as_array().unwrap();
	assert_eq!(names.len(), 20);
	let ids: Vec<_> = names
		.iter()
		.enumerate()
		.filter(|(_, x)| *x == arm)
		.map(|(i, _)| i)
		.collect();
	assert_eq!(ids.len(), 1);
	let start = ids[0] * 9;
	record["rows"]
		.as_array()
		.unwrap()
		.iter()
		.map(|row| {
			assert_eq!(text(&row[0]).len(), 64);
			let bytes = STANDARD.decode(text(&row[1])).unwrap();
			assert_eq!(bytes.len(), 20 * 9 * 4);
			let value: Vec<_> = bytes
				.chunks_exact(4)
				.map(|b| f32::from_le_bytes(b.try_into().unwrap()))
				.collect();
			assert!(value.iter().all(|x| x.is_finite()));
			value[start..start + 7].try_into().unwrap()
		})
		.collect()
}

// Input prices are positive strings in a 1e-5 grid, reference in a 1e-6 grid.
// Form the rational spread before one binary64 division.
fn micro(price: &Value) -> i64 {
	let s = text(price);
	let (whole, frac) = s.split_once('.').unwrap_or((&s, ""));
	assert!(frac.len() <= 6);
	let part = if frac.is_empty() {
		0
	} else {
		frac.parse::<i64>().unwrap()
	};
	let v = whole.parse::<i64>().unwrap() * 1_000_000 + part * 10i64.pow(6 - frac.len() as u32);
	assert!(v > 0 && v < 100_000_000);
	v
}
fn spread(state: &Value) -> f64 {
	assert_eq!(state["instrument"], "EUR.USD");
	assert_eq!(state["horizon_sec"], 300);
	let q = state["quotes"].as_array().unwrap().last().unwrap();
	let (bid, ask, reference) = (micro(&q[1]), micro(&q[2]), micro(&state["reference_mid"]));
	assert_eq!(q[0], 0);
	assert!(ask >= bid);
	assert_eq!(ask + bid, 2 * reference);
	(10_000 * (ask - bid)) as f64 / reference as f64
}

fn execution(x: &Value) -> Option<Execution> {
	assert_eq!(x["actual_fill_claim"], false);
	assert_eq!(x["quote_execution_assumption"], true);
	if x.get("reason").is_some() {
		assert_eq!(x["status"], "EXECUTION_REJECTED");
		return None;
	}
	assert_eq!(x["status"], "EXECUTION_VALID");
	assert_eq!(number(&x["extra_fee_bps"]), 0.1);
	let [b, a, d, c] = [
		"entry_bid_int",
		"entry_ask_int",
		"exit_bid_int",
		"exit_ask_int",
	]
	.map(|key| index(&x[key]));
	assert!(b > 0 && d > 0 && a >= b && c >= d);
	let entry = (a + b) as f64 / 200_000.0;
	let exit = (c + d) as f64 / 200_000.0;
	assert_eq!(entry, number(&x["entry_mid"]));
	assert_eq!(exit, number(&x["exit_mid"]));
	let gross = 10_000.0 * (exit - entry) / entry;
	let spread = (a - b + c - d) as f64 / 100_000.0;
	let spread_cost = 10_000.0 * spread / (2.0 * entry);
	assert_eq!(gross, number(&x["gross"]));
	assert_eq!(spread_cost, number(&x["spread_cost"]));
	Some(Execution { gross, spread_cost })
}

fn inputs_to_slots(input: &Value, labels: &Value, executions: &Value, pred: &Value) -> [Slot; 40] {
	let slots = input["slots"].as_array().unwrap();
	let rows = input["rows"].as_array().unwrap();
	assert_eq!(slots.len(), 40);
	assert_eq!(labels.as_array().unwrap().len(), 40);
	assert_eq!(executions.as_object().unwrap().len(), 40);
	assert_eq!(pred["rows"].as_array().unwrap().len(), rows.len());
	assert_eq!(pred["input_slots"].as_array().unwrap().len(), rows.len());
	let mut next = 0;
	let result = std::array::from_fn(|t| {
		let s = &slots[t];
		let l = &labels[t];
		let x = &executions[t.to_string()];
		for v in [s, l, x] {
			assert_eq!(index(&v["slot"]), t);
			assert_eq!(v["intent_ms"], s["intent_ms"]);
		}
		if t > 0 {
			assert_eq!(
				index(&s["intent_ms"]),
				index(&slots[t - 1]["intent_ms"]) + 900_000
			)
		}
		let label = l.get("primary_operational_class").map(index);
		assert_eq!(label.is_some(), l["status"] == "LABEL_VALID");
		let input_spread = s.get("index").map(|id| {
			let j = index(id);
			assert_eq!(j, next);
			next += 1;
			assert_eq!(s["status"], "INPUT_VALID");
			assert_eq!(index(&rows[j]["slot"]), t);
			assert_eq!(index(&pred["input_slots"][j]), t);
			assert_eq!(rows[j]["intent_ms"], s["intent_ms"]);
			let state = &rows[j]["state"];
			assert_eq!(s["anchor_ms"], state["anchor_ms"]);
			if label.is_some() {
				assert_eq!(l["anchor_ms"], state["anchor_ms"])
			}
			spread(state)
		});
		assert_eq!(input_spread.is_some(), s["status"] == "INPUT_VALID");
		Slot {
			input_spread,
			label,
			execution: execution(x),
		}
	});
	assert_eq!(rows.len(), next);
	result
}

fn archived_cases(c: &Value, slots: &[Slot; 40]) -> Vec<ArchivedCase> {
	let n = c["slots"].as_array().unwrap().len();
	for key in ["nll", "brier", "prediction"] {
		assert_eq!(c[key].as_array().unwrap().len(), n)
	}
	(0..n)
		.map(|i| {
			let slot = index(&c["slots"][i]);
			if let Some(y) = c.get("y") {
				assert_eq!(slots[slot].label, Some(index(&y[i])))
			}
			ArchivedCase {
				slot,
				nll: number(&c["nll"][i]),
				brier: number(&c["brier"][i]),
				prediction: index(&c["prediction"][i]),
			}
		})
		.collect()
}

impl Files {
	pub fn replay(
		&self,
		protocol: &Value,
		group: &Value,
		panel: &ObservedQualityPanel,
	) -> Result<(ObservedQualityPanel, Value)> {
		let day = text(&group["day"]);
		let primary = day == "20261210";
		let case_name = if primary {
			"analysis/per_case_scores.json"
		} else {
			"multiday/analysis/cases.json"
		};
		let analysis = if primary {
			"current_environment_analysis"
		} else {
			"multiday/analysis"
		};
		let actions = &self.content[&format!("{analysis}/actions.json")];
		let cases = &self.content[case_name];
		let name = |key: &str| format!("{day}/{key}.json");
		let get = |key: &str| &self.content[&name(key)];
		let pin = |key: &str| &self.pins[name(key)];
		for key in [
			"labels",
			"executions",
			"inputs",
			"predictions",
			"protocol",
			"prediction_freeze",
		] {
			assert_eq!(pin(key), &group["binding"][key])
		}
		for key in ["manifest", "actions"] {
			let key_name = if key == "manifest" {
				"analysis_sha256"
			} else {
				"actions_sha256"
			};
			assert_eq!(
				self.pins[format!("{analysis}/{key}.json")],
				group["binding"][key_name]
			);
		}
		let seal = get("prediction_freeze");
		let receipt = get("outcome_receipt");
		let pred = get("predictions");
		let proto = get("protocol");
		assert_eq!(*pin("inputs"), seal["input_sha256"]);
		assert_eq!(*pin("predictions"), seal["prediction_sha256"]);
		assert_eq!(*pin("protocol"), seal["protocol_sha256"]);
		assert_eq!(*pin("protocol"), pred["protocol_sha256"]);
		assert_eq!(*pin("protocol"), get("inputs")["protocol_sha256"]);
		for key in ["prediction", "protocol", "labels", "executions"] {
			let source = if key == "prediction" {
				"predictions"
			} else {
				key
			};
			assert_eq!(*pin(source), receipt[format!("{key}_sha256")])
		}
		assert_eq!(receipt["prediction_frozen_at_utc"], seal["frozen_at_utc"]);
		assert!(text(&seal["frozen_at_utc"]) < text(&receipt["outcomes_computed_at_utc"]));
		assert_eq!(proto["models"]["base"], BASE_SHA);
		assert_eq!(proto["models"]["parent"], PARENT_SHA);
		assert_eq!(proto["control"]["discount"], 0.9375);
		assert_eq!(proto["control"]["slots_per_hour"], 4);
		assert_eq!(proto["control"]["maximum_actions_per_hour_per_arm"], 2);

		let fresh = &self.content["recomputed_fit_current/results.json"];
		let fit_receipt = &self.content["recomputed_fit_current/receipt.json"];
		assert_eq!(
			self.pins["recomputed_fit_current/results.json"],
			protocol["fit_sha256"]
		);
		assert_eq!(fit_receipt["results_sha256"], protocol["fit_sha256"]);
		assert_eq!(fresh["arms"], pred["arms"]);
		assert_eq!(fresh["input_slots"], json!((0..32).collect::<Vec<_>>()));
		let design = &self.content["frozen_fit_inputs.json"]["design"]["fit"];
		assert_eq!(design.as_array().unwrap().len(), 32);
		let fit_spreads = std::array::from_fn(|i| number(&design[i]["spread"]));
		let slots = inputs_to_slots(get("inputs"), get("labels"), get("executions"), pred);
		let mut arms = BTreeMap::new();
		for id in panel.arms.keys() {
			let adapter_sha256 = if id == "000" {
				PARENT_SHA.to_owned()
			} else {
				text(&proto["patches"][id])
			};
			let key = if primary {
				format!("raw_current_own_Q/{id}/0.1")
			} else {
				format!("{day}/raw/{id}/0.1/mean_Q")
			};
			let act: Vec<i8> = serde_json::from_value(actions[key].clone()).unwrap();
			let case_key = if primary {
				id.clone()
			} else {
				format!("{day}/raw/{id}")
			};
			let arm_cases = archived_cases(&cases[case_key], &slots);
			let raw = unpack(pred, id);
			let mut current = [None; 40];
			for (i, frame) in raw.into_iter().enumerate() {
				current[index(&pred["input_slots"][i])] = Some(frame);
			}
			let fit = unpack(fresh, id).try_into().unwrap();
			arms.insert(
				id.clone(),
				RawArm {
					adapter_sha256,
					fit,
					current,
					cases: arm_cases,
					actions: act.try_into().unwrap(),
				},
			);
		}
		let source = RawDay {
			protocol_sha256: panel.protocol_sha256.clone(),
			panel_sha256: panel.panel_sha256.clone(),
			slots,
			fit_spreads,
			arms,
		};
		let report = recompute_historical_panel(panel, &source)?;
		let summary = json!({
			"manifest_sha256":MANIFEST,"profile":PROFILE,
			"source_files":self.content.len(),"raw_slot_inputs":slots.iter().filter(|s|s.input_spread.is_some()).count(),
			"valid_execution_quotes":slots.iter().filter(|s|s.execution.is_some()).count(),
			"nll_brier_argmax_cases":panel.label_slots.len()*panel.arms.len(),
			"actions_replanned":40*panel.arms.len(),"action_disagreements":0,
			"observed_actions":report.observed_action_count,"missing_payoff_actions":report.missing_action_count,
			"max_abs_case_nll_difference":report.max_abs_case_nll_difference,
			"max_abs_case_brier_difference":report.max_abs_case_brier_difference,
			"max_abs_mean_nll_difference":report.max_abs_mean_nll_difference,
			"max_abs_marginal_bound_difference":report.max_abs_utility_difference,
			"max_abs_paired_bound_difference":report.max_abs_paired_difference,
			"strict_comparison_disagreements":0,
		});
		Ok((report.panel, summary))
	}
}
