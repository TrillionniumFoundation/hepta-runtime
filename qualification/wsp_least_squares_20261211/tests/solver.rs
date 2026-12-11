//! Exact small-system roots and fail-closed profile boundaries.
use hepta_runtime::weight_least_squares::{FrozenLeastSquaresDesign, FrozenPlanProvenance};
use hepta_runtime::weight_owner::{sha256, EvaluationContext, WeightBinding, WeightSnapshot};

fn hash(values: &[f64]) -> String {
	sha256(
		&values
			.iter()
			.flat_map(|x| x.to_le_bytes())
			.collect::<Vec<_>>(),
	)
}

fn provenance(x: &[f64], b: &[f64]) -> FrozenPlanProvenance {
	let binding = WeightBinding {
		model: sha256(b"model"),
		frozen_base: sha256(b"base"),
		encoder: sha256(b"encoder"),
		state_schema: sha256(b"ordered"),
		decoder: sha256(b"decoder"),
		objective: sha256(b"objective"),
	};
	FrozenPlanProvenance {
		predecessor: WeightSnapshot {
			epoch: 1,
			binding,
			previous: None,
			transition: sha256(b"genesis"),
		},
		basis_sha256: sha256(b"basis"),
		design_sha256: hash(x),
		residual_sha256: hash(b),
		source_dataset_sha256: sha256(b"training"),
		target_recipe_sha256: sha256(b"target"),
		protocol_sha256: sha256(b"protocol"),
		evaluation_context: EvaluationContext {
			dataset: sha256(b"evaluation"),
			evaluator_program: sha256(b"program"),
			metric_schema: sha256(b"metric"),
			cost_model: sha256(b"cost"),
		},
	}
}
#[test]
fn active_and_interior_solutions_have_valid_supporting_bounds() {
	let x = [1.0, 0.0, 0.0, 1.0];
	let b = [3.0, 4.0];
	let design = FrozenLeastSquaresDesign::from_rows(2, &x, &b, provenance(&x, &b)).unwrap();
	let interior = design.solve(6.0).unwrap();
	assert_eq!(interior.coefficients, b);
	assert_eq!(interior.dual_eta, 0.0);
	assert_eq!(interior.objective_diagnostic, 0.0);
	let active = design.solve(2.5).unwrap();
	assert!(active.norm_upper <= 2.5);
	assert!((active.dual_eta - 1.0).abs() < 1e-12);
	assert!((active.coefficients[0] - 1.5).abs() < 1e-12);
	assert!((active.coefficients[1] - 2.0).abs() < 1e-12);
	assert!(active.supporting_lower_bound <= 3.125);
	assert!(active.objective_upper >= 3.125);
	assert!(active.convex_gap_upper < 1e-10);
	assert!(active.objective_lower - 3.125 <= active.convex_gap_upper);
}
#[test]
fn malformed_or_ill_conditioned_rows_and_infeasible_radii_fail_closed() {
	let b = [1.0, 1.0];
	for x in [
		[1.0, 1.0, 1.0, 1.0],
		[1.0, 0.0, 0.0, 1e-8],
		[1.0, f64::NAN, 0.0, 1.0],
		[f64::MAX, 0.0, 0.0, 1.0],
	] {
		assert!(FrozenLeastSquaresDesign::from_rows(2, &x, &b, provenance(&x, &b)).is_err());
	}
	let x = [1.0, 0.0, 0.0, 1.0];
	assert!(FrozenLeastSquaresDesign::from_rows(0, &x, &b, provenance(&x, &b)).is_err());
	assert!(FrozenLeastSquaresDesign::from_rows(2, &x[..3], &b, provenance(&x, &b)).is_err());
	let design = FrozenLeastSquaresDesign::from_rows(2, &x, &b, provenance(&x, &b)).unwrap();
	for radius in [
		0.0,
		-1.0,
		f64::NAN,
		f64::INFINITY,
		f64::MAX,
		f64::from_bits(1),
	] {
		assert!(design.solve(radius).is_err());
	}
}
#[test]
fn permuting_rows_changing_residual_or_omitting_base_invalidates_frozen_inputs() {
	let x = [1.0, 0.0, 0.0, 1.0];
	let b = [3.0, 4.0];
	let p = provenance(&x, &b);
	assert!(FrozenLeastSquaresDesign::from_rows(2, &[0.0, 1.0, 1.0, 0.0], &b, p.clone()).is_err());
	assert!(FrozenLeastSquaresDesign::from_rows(2, &x, &[4.0, 3.0], p.clone()).is_err());
	let mut invalid = p;
	invalid.predecessor.binding.frozen_base.clear();
	assert!(FrozenLeastSquaresDesign::from_rows(2, &x, &b, invalid).is_err());
}
