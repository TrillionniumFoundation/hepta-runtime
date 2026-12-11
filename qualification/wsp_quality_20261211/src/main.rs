//! Negative historical replay. No real receipt or signing key is available here.
mod row_fixture;
use hepta_runtime::weight_owner::*;
use hepta_runtime::weight_quality::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

const SOURCE_SHA: &str = "14896b90eeff7561046e5e7e8a22153d7f7559ce14cdec26c1266fa8623d6b24";
const PARENT_SHA: &str = "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73";
const CANDIDATE_SHA: &str = "31b93d48dd9ef826755180cac54cff7ef88ccc5048f3ac1360a669306c4c5b68";
const BASE_SHA: &str = "9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204";

struct NoIndependentEvidence;
impl IndependentQualityVerifier for NoIndependentEvidence {
	fn verify_panel(
		&self,
		_: &FrozenQualityContest,
		_: &ObservedQualityPanel,
		_: &[u8],
	) -> Result<String> {
		Err(io::Error::new(
			io::ErrorKind::PermissionDenied,
			"no independently authenticated quality receipt",
		))
	}
}
struct NoFinalUse;
impl WeightEvaluationAuthority for NoFinalUse {
	fn verify(&self, _: &EvaluationBinding, _: &[u8]) -> Result<EvaluationVerdict> {
		panic!("an ineligible historical proposal must not reach final-use authorization");
	}
}

fn digest(value: &Value) -> String {
	sha256(&serde_json::to_vec(value).unwrap())
}
fn number(value: &Value) -> f64 {
	value.as_f64().unwrap()
}
fn text(value: &Value) -> String {
	value.as_str().unwrap().to_owned()
}

fn day_replay(
	protocol: &Value,
	group: &Value,
	parent: &[u8],
	candidate: &[u8],
	sources: Option<&row_fixture::Files>,
) -> Result<Value> {
	let day = text(&group["day"]);
	let protocol_sha = digest(protocol);
	let panel_sha = digest(&json!([
		day,
		group["binding"],
		group["label_slots"],
		group["n_scheduled"]
	]));
	let scheduled = group["n_scheduled"].as_u64().unwrap() as usize;
	let slots: Vec<usize> = serde_json::from_value(group["label_slots"].clone()).unwrap();
	assert_eq!(slots.len(), group["n"].as_u64().unwrap() as usize);
	let slot_digest = ordered_label_slots_digest(&slots)?;
	let parent_binding = WeightBinding {
		model: sha256(parent),
		frozen_base: text(&protocol["base_sha256"]),
		encoder: text(&protocol["fit_sha256"]),
		state_schema: text(&protocol["state_sha256"]),
		decoder: text(&protocol["policy_sha256"]),
		objective: protocol_sha.clone(),
	};
	let scratch = tempfile::tempdir()?;
	let owner =
		IsolatedWeightOwner::initialize(&scratch.path().join("owner"), parent, parent_binding)?;
	let pinned = owner.snapshot()?;
	let mut successor = pinned.snapshot.binding.clone();
	successor.model = sha256(candidate);
	let context = EvaluationContext {
		dataset: panel_sha.clone(),
		evaluator_program: sources.map_or_else(
			|| text(&protocol["builder_sha256"]),
			|f| f.program(&protocol["builder_sha256"]),
		),
		metric_schema: digest(&json!([
			protocol["rule"],
			protocol["forecast"],
			protocol["utility"]
		])),
		cost_model: digest(&json!([
			protocol["extra_fee_bp"],
			protocol["schedule"],
			group["binding"]["executions"]
		])),
	};
	let staged = owner.prepare(
		pinned.snapshot.clone(),
		candidate,
		successor,
		context,
		WeightTransitionKind::Edit,
		digest(&json!([SOURCE_SHA, day, "historical-negative-only"])),
	)?;
	let expected = [
		("000", ReferenceRole::Parent),
		("prior1", ReferenceRole::PriorOnly),
		("shift1", ReferenceRole::ShiftedLabels),
		("GD1", ReferenceRole::Gradient),
		("Adam1", ReferenceRole::Adam),
	];
	let mut references = BTreeMap::new();
	let mut pairs = BTreeMap::new();
	for (id, role) in expected {
		references.insert(
			id.to_owned(),
			FrozenReference {
				role,
				adapter_sha256: text(&group["values"][id]["adapter_sha256"]),
			},
		);
		let interval = &group["candidate_minus_reference_utility"][id];
		pairs.insert(id.to_owned(), [number(&interval[0]), number(&interval[1])]);
	}
	let mut arms = BTreeMap::new();
	for (id, row) in group["values"].as_object().unwrap() {
		arms.insert(
			id.clone(),
			ObservedArm {
				adapter_sha256: text(&row["adapter_sha256"]),
				label_slots_sha256: slot_digest.clone(),
				nll: number(&row["nll"]),
				utility: [number(&row["utility_lo"]), number(&row["utility_hi"])],
				effective_radius: number(&row["effective_radius"]),
				exact_radius_guard: row["radius_guard"].as_bool().unwrap(),
				archived_affine_max_abs: number(&row["archived_affine_protection_max_abs"]),
				exact_affine_guard: row["affine_guard"].as_bool().unwrap(),
				current_kernel_guard: row["current_kernel_guard"].as_bool(),
			},
		);
	}
	let contest = FrozenQualityContest {
		protocol_sha256: protocol_sha.clone(),
		panel_sha256: panel_sha.clone(),
		scheduled_slots: scheduled,
		label_slots: slots.clone(),
		references,
		candidates: BTreeMap::from([("direct1".to_owned(), staged.clone())]),
		effective_radius: number(&protocol["radius"]),
		raw_logit_guard: number(&protocol["raw_guard"]),
		declared_after_outcomes: protocol["declared_after_outcomes"].as_bool().unwrap(),
	};
	let panel = ObservedQualityPanel {
		protocol_sha256: protocol_sha,
		panel_sha256: panel_sha,
		scheduled_slots: scheduled,
		label_slots: slots,
		already_exposed: group["already_exposed"].as_bool().unwrap(),
		arms,
		paired_utility: BTreeMap::from([("direct1".to_owned(), pairs)]),
	};
	let (panel, diagnostics) = if let Some(files) = sources {
		let (recomputed, summary) = files.replay(protocol, group, &panel)?;
		(recomputed, Some(summary))
	} else {
		(panel, None)
	};
	// The bool in the private source is not accepted as evidence. The host
	// verifier is deliberately unavailable; neither a hash nor the source's
	// required decision can grant publication permission.
	let receipt = b"negative-qualification-no-independent-receipt";
	let report = assess_quality(&contest, &panel, receipt, &NoIndependentEvidence)?;
	assert_eq!(report.selected_for_final_verification, None);
	let vetoes = &report.candidates["direct1"].vetoes;
	for required in [
		QualityVeto::AlreadyExposed,
		QualityVeto::PostOutcomePlan,
		QualityVeto::MissingIndependentReceipt,
		QualityVeto::RadiusFailed,
		QualityVeto::ArchivedAffineFailed,
		QualityVeto::CurrentKernelFailedOrUnknown,
	] {
		assert!(vetoes.contains(&required));
	}
	let gate = QualityGatedAuthority {
		contest: &contest,
		panel: &panel,
		quality_verifier: &NoIndependentEvidence,
		final_authority: &NoFinalUse,
	};
	let outcome = owner.complete(&staged, receipt, &gate, &NoopPublicationObserver)?;
	assert_eq!(outcome.status, WeightOutcomeKind::Rejected);
	assert_eq!(owner.outcome(&staged.transaction)?, outcome);
	assert_eq!(owner.snapshot()?, pinned);
	let mut result = json!({
		"day": day, "label_count": panel.label_slots.len(), "scheduled_slots": scheduled,
		"control_count": contest.references.len(), "candidate": "direct1",
		"vetoes": vetoes, "selected": false, "real_independent_receipt": false,
		"owner_status": "Rejected", "owner_parent_unchanged": true,
		"owner_transaction_sha256": staged.transaction, "veto_audit_sha256": outcome.evidence,
	});
	if let Some(summary) = diagnostics {
		result["row_replay"] = summary;
	}
	Ok(result)
}

fn main() -> Result<()> {
	let args: Vec<_> = std::env::args_os().skip(1).collect();
	if !(2..=3).contains(&args.len()) {
		return Err(io::Error::other(
			"usage: quality-gate INPUT.json FIXTURE_DIR [FROZEN_ROW_DIR]",
		));
	}
	let source = std::fs::read(&args[0])?;
	assert_eq!(sha256(&source), SOURCE_SHA);
	let document: Value = serde_json::from_slice(&source).map_err(io::Error::other)?;
	let protocol = &document["protocol"];
	assert_eq!(protocol["candidate"], "direct1");
	assert_eq!(protocol["baseline"], "000");
	assert_eq!(protocol["base_sha256"], BASE_SHA);
	assert_eq!(number(&protocol["radius"]), 0.42);
	assert_eq!(number(&protocol["raw_guard"]), 1e-6);
	assert_eq!(number(&protocol["extra_fee_bp"]), 0.1);
	let fixtures = Path::new(&args[1]);
	let parent = std::fs::read(fixtures.join("parent_adapter.safetensors"))?;
	let candidate = std::fs::read(fixtures.join("direct1.safetensors"))?;
	assert_eq!(sha256(&parent), PARENT_SHA);
	assert_eq!(sha256(&candidate), CANDIDATE_SHA);
	let sources = args
		.get(2)
		.map(|root| row_fixture::Files::read(Path::new(root)))
		.transpose()?;
	let schema = if sources.is_some() {
		"hepta.wsp.quality.negative-owner-rows.v1"
	} else {
		"hepta.wsp.quality.negative-owner-replay.v1"
	};
	let groups = document["groups"].as_array().unwrap();
	assert_eq!(groups.len(), 4);
	let mut results = Vec::new();
	for (day, group) in ["20261207", "20261208", "20261209", "20261210"]
		.into_iter()
		.zip(groups)
	{
		assert_eq!(group["day"], day);
		results.push(day_replay(
			protocol,
			group,
			&parent,
			&candidate,
			sources.as_ref(),
		)?);
	}
	println!(
		"{}",
		serde_json::to_string_pretty(&json!({
			"schema":schema, "input_sha256":SOURCE_SHA,
			"adapter_sha256":CANDIDATE_SHA,"base_sha256":BASE_SHA,"parent_sha256":PARENT_SHA,
			"days":results,"selected":0,"published":0,"real_authorizations":0,
		}))
		.unwrap()
	);
	Ok(())
}
