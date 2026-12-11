//! Offline qualification of both frozen direct-target subspaces. No publication.
use hepta_runtime::weight_laya_basis::{LayaEditBudget, ValidatedLayaBasis};
use hepta_runtime::weight_least_squares::{
	plan_laya_edit, FrozenLeastSquaresDesign, FrozenPlanProvenance,
};
use hepta_runtime::weight_owner::{sha256, EvaluationContext, IsolatedWeightOwner, WeightBinding};
use serde_json::{json, Value};
use std::error::Error;
use std::io::{self, Write};
use std::path::Path;

fn read_fixture(directory: &Path, manifest: &Value, name: &str) -> io::Result<Vec<u8>> {
	let bytes = std::fs::read(directory.join(name))?;
	if manifest["files"][name]["sha256"] != sha256(&bytes)
		|| manifest["files"][name]["bytes"] != bytes.len()
	{
		return Err(io::Error::other("fixture hash or length mismatch"));
	}
	Ok(bytes)
}

fn floats(bytes: &[u8]) -> Vec<f64> {
	assert!(bytes.len().is_multiple_of(8));
	bytes
		.chunks_exact(8)
		.map(|chunk| f64::from_le_bytes(chunk.try_into().unwrap()))
		.collect()
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
	let mut file = std::fs::File::create_new(path)?;
	file.write_all(bytes)?;
	file.sync_all()
}

fn word(bytes: &[u8], start: usize) -> f64 {
	f64::from(f32::from_le_bytes(
		bytes[start..start + 4].try_into().unwrap(),
	))
}

fn run(input: &Path, output: &Path, rank: usize) -> Result<Value, Box<dyn Error>> {
	let manifest: Value = serde_json::from_str(include_str!("../fixtures_manifest.json"))?;
	let (design_name, basis_name, protocol) = if rank == 64 {
		(
			"design.f64",
			"basis.f64",
			&include_bytes!("../PROTOCOL.md")[..],
		)
	} else {
		(
			"protected_design.f64",
			"protected_basis.f64",
			&include_bytes!("../PROTECTED_PROTOCOL.md")[..],
		)
	};
	let protocol_digest = sha256(protocol);
	let protocol_key = if rank == 64 {
		"protocol_sha256"
	} else {
		"protected_protocol_sha256"
	};
	assert_eq!(protocol_digest, manifest[protocol_key].as_str().unwrap());
	let design = floats(&read_fixture(input, &manifest, design_name)?);
	let residual = floats(&read_fixture(input, &manifest, "residual.f64")?);
	let basis_bytes = read_fixture(input, &manifest, basis_name)?;
	let parent_bytes = read_fixture(input, &manifest, "parent.safetensors")?;
	let protected = floats(&read_fixture(input, &manifest, "protected.f64")?);
	assert_eq!(design.len(), 2758 * rank);
	assert_eq!(residual.len(), 2758);
	assert_eq!(protected.len(), 14 * 768);
	let identity = |field: &str| manifest[field].as_str().unwrap().to_owned();
	let file_identity = |file: &str| {
		manifest["files"][file]["sha256"]
			.as_str()
			.unwrap()
			.to_owned()
	};
	let binding = WeightBinding {
		model: sha256(&parent_bytes),
		frozen_base: identity("frozen_base_sha256"),
		encoder: sha256(b"qualification-encoder-not-live-loader"),
		state_schema: sha256(b"qualification-ordered-archived-design"),
		decoder: sha256(b"qualification-seven-way-centered-logits"),
		objective: protocol_digest.clone(),
	};
	let scratch = tempfile::tempdir()?;
	let owner =
		IsolatedWeightOwner::initialize(&scratch.path().join("owner"), &parent_bytes, binding)?;
	let parent = owner.snapshot()?;
	let basis = ValidatedLayaBasis::from_f64_le(
		parent.snapshot.clone(),
		rank,
		&basis_bytes,
		&file_identity(basis_name),
	)?;
	let provenance = FrozenPlanProvenance {
		predecessor: parent.snapshot.clone(),
		basis_sha256: basis.sha256().to_owned(),
		design_sha256: file_identity(design_name),
		residual_sha256: file_identity("residual.f64"),
		source_dataset_sha256: identity("source_training_sha256"),
		target_recipe_sha256: identity("source_solve_sha256"),
		protocol_sha256: protocol_digest.clone(),
		evaluation_context: EvaluationContext {
			dataset: file_identity("protected.f64"),
			evaluator_program: sha256(b"qualification-only-raw-protected-diagnostic"),
			metric_schema: sha256(b"qualification-max-absolute-protected-logit-drift-1e-6"),
			cost_model: sha256(b"no-economic-evaluation-in-this-qualification"),
		},
	};
	let frozen = FrozenLeastSquaresDesign::from_rows(rank, &design, &residual, provenance)?;
	let mut summaries = Vec::new();
	for (index, radius) in [0.002, 0.42, 4.2].into_iter().enumerate() {
		let budget = LayaEditBudget {
			maximum_effective_delta_l2: radius,
			maximum_effective_error_l2: 2e-7,
			maximum_parameter_delta_l2: 5000.0,
		};
		let plan = plan_laya_edit(&parent, &basis, &frozen, budget)?;
		let receipt = plan.receipt();
		let stem = format!("rank{rank}_direct{index}");
		write_new(
			&output.join(format!("{stem}.plan.json")),
			&serde_json::to_vec_pretty(receipt)?,
		)?;
		let candidate = plan
			.bytes()
			.ok_or_else(|| io::Error::other("no feasible F32 materialization"))?;
		let edit = receipt.materialization.as_ref().unwrap();
		let solution = &receipt.attempts.last().unwrap().solution;
		let coefficients: Vec<u8> = solution
			.coefficients
			.iter()
			.flat_map(|v| v.to_le_bytes())
			.collect();
		assert_eq!(sha256(&coefficients), edit.coefficients_sha256);
		assert_eq!(sha256(candidate), edit.candidate.model);
		assert_eq!(edit.budget.maximum_effective_delta_l2, radius);
		assert_eq!(edit.target_byte_start, 6496);
		assert_eq!(edit.target_byte_end, 9568);
		assert_eq!(&candidate[..6496], &parent_bytes[..6496]);
		assert_eq!(&candidate[9568..], &parent_bytes[9568..]);
		write_new(&output.join(format!("{stem}.alpha.f64")), &coefficients)?;
		write_new(&output.join(format!("{stem}.safetensors")), candidate)?;
		let scale = word(&parent_bytes, 9568);
		let represented: Vec<_> = (0..768)
			.map(|i| {
				let offset = 6496 + 4 * i;
				(word(candidate, offset) - word(&parent_bytes, offset)) * scale
			})
			.collect();
		let drift = protected
			.chunks_exact(768)
			.map(|row| {
				row.iter()
					.zip(&represented)
					.map(|(x, y)| x * y)
					.sum::<f64>()
					.abs()
			})
			.fold(0.0, f64::max);
		assert!(drift.is_finite());
		let staged = plan.prepare(&owner, &sha256(stem.as_bytes()))?;
		assert_eq!(staged.candidate, edit.candidate);
		assert_eq!(owner.snapshot()?, parent);
		let mut attempts = serde_json::to_value(&receipt.attempts)?;
		for attempt in attempts.as_array_mut().unwrap() {
			// Aggregate logs never publish private coefficient vectors.
			attempt["solution"]
				.as_object_mut()
				.unwrap()
				.remove("coefficients");
		}
		summaries.push(json!({
            "index": index, "original_strict_radius": radius, "attempts": attempts,
            "actual_candidate_sha256": edit.candidate.model,
            "effective_delta_l2_diagnostic": edit.effective_delta_l2_diagnostic,
            "parameter_delta_l2_diagnostic": edit.parameter_delta_l2_diagnostic,
            "effective_error_squared_upper": edit.effective_error_squared_upper,
            "exact_parameter_squared_units_hex": edit.exact_parameter_squared_units_hex,
            "exact_parameter_squared_unit_exponent": edit.exact_parameter_squared_unit_exponent,
            "conservative_effective_parameter_radius_f64_bits": edit.conservative_effective_parameter_radius_f64_bits,
            "non_target_bytes_unchanged": edit.non_target_bytes_unchanged,
            "protected_raw_logit_max_drift_diagnostic": drift, "protected_threshold": 1e-6,
            "protected_raw_gate_diagnostic_pass": drift <= 1e-6,
            "staged_for_isolated_evaluation": true, "staged_transaction_sha256": staged.transaction,
            "published": false, "accepted": false,
        }));
	}
	Ok(json!({
		"protocol_sha256": protocol_digest, "rows": frozen.row_count(), "rank": frozen.rank(),
		"radii": summaries, "owner_still_parent": owner.snapshot()? == parent,
		"maximum_effective_error_l2": 2e-7, "maximum_parameter_delta_l2": 5000.0,
	}))
}

fn main() -> Result<(), Box<dyn Error>> {
	let arguments: Vec<_> = std::env::args_os().skip(1).collect();
	if arguments.len() != 2 {
		return Err(io::Error::other("usage: qualification INPUT_DIR NEW_OUTPUT_DIR").into());
	}
	let input = Path::new(&arguments[0]);
	let output = Path::new(&arguments[1]);
	std::fs::create_dir(output)?;
	let results: Result<Vec<_>, _> = [64, 50]
		.into_iter()
		.map(|rank| run(input, output, rank))
		.collect();
	let summary = json!({
		"schema":"hepta.wsp.laya.frozen-rows.native-qualification.v1",
		"scope":"numeric and materialization only; controlled fixture provenance; no economic evaluation",
		"designs": results?, "private_data_published": false, "scientific_acceptance": false,
	});
	write_new(
		&output.join("summary.json"),
		&serde_json::to_vec_pretty(&summary)?,
	)?;
	println!("{}", serde_json::to_string_pretty(&summary)?);
	Ok(())
}
