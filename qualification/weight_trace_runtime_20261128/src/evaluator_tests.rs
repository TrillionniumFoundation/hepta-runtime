// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Reject drift between the production source closure and standalone evidence.

#[test]
fn source_closure_matches_the_production_identity_declaration() {
	let source = include_str!("../../../src/mcp/weight_smallhcsn.rs");
	let (_, tail) = source
		.split_once("pub fn evaluator_identity() -> String {")
		.unwrap();
	let (function, _) = tail.split_once("\n}\n").unwrap();
	let declared: Vec<_> = function
		.split("include_bytes!(\"")
		.skip(1)
		.map(|part| part.split_once('"').unwrap().0)
		.collect();
	let bound: Vec<_> = super::PRODUCTION_SOURCES
		.iter()
		.map(|(path, _)| *path)
		.collect();
	assert!(!declared.is_empty());
	assert_eq!(
		declared, bound,
		"standalone source closure must follow production"
	);
}

#[test]
fn standalone_context_has_a_distinct_non_placeholder_identity() {
	let production: Vec<_> = super::PRODUCTION_SOURCES
		.iter()
		.flat_map(|(_, bytes)| bytes.iter().copied())
		.collect();
	let standalone = super::evaluator_identity();
	assert_eq!(standalone.len(), 64);
	assert_ne!(standalone, super::sha(&production));
	assert_ne!(standalone, super::sha(&[]));
	assert_eq!(standalone, super::evaluator_identity());
}
