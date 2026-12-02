// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Strict profile and parser negative fixtures, without actual model execution.
use super::*;

#[test]
fn shape_inventory_is_closed() {
	let shapes = expected_shapes();
	assert_eq!(shapes.len(), 126);
	assert_eq!(
		shapes
			.values()
			.map(|s| s.iter().product::<usize>())
			.sum::<usize>(),
		WORDS
	);
	assert_eq!(shapes["mixer.5.read.weight"], vec![96, 80]);
	assert!(!shapes.contains_key("mixer.0.wire.weight"));
}

#[test]
fn truncated_and_oversized_packets_are_rejected() {
	for raw in [vec![], b"AVTEXTP1".to_vec(), vec![0_u8; PACKET_CAP + 1]] {
		assert!(decode(&raw).is_err());
	}
}

#[test]
fn finite_tensor_and_extra_key_gates() {
	let tensors = expected_shapes()
		.into_iter()
		.map(|(name, shape)| {
			let n = shape.iter().product();
			(
				name,
				Tensor {
					shape,
					values: vec![0.0; n],
				},
			)
		})
		.collect();
	let mut model = Model { tensors };
	model.tensors.get_mut("law.kappa").unwrap().values[0] = 0.3;
	assert!(model.validate().is_ok());
	model.tensors.get_mut("law.reset").unwrap().values[0] = f32::NAN;
	assert!(model.validate().is_err());
	model.tensors.get_mut("law.reset").unwrap().values[0] = 0.0;
	model.tensors.insert(
		"invented.belief_head".to_string(),
		Tensor {
			shape: vec![1],
			values: vec![0.0],
		},
	);
	assert!(model.validate().is_err());
}
