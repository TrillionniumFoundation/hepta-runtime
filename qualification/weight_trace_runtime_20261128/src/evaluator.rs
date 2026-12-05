// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Shared production-source evaluator within the required `crate::mcp` ancestor.
//! No production module is rewritten and no admission or witness check is replaced.

#[path = "../../../src/mcp/weight_smallhcsn/bound_io.rs"]
pub mod bound_io;
#[path = "../../../src/mcp/weight_smallhcsn/deadline.rs"]
pub mod deadline;
#[path = "../../../src/mcp/weight_smallhcsn/late_quote.rs"]
pub mod late_quote;
#[path = "../../../src/mcp/weight_smallhcsn/matrix.rs"]
pub mod matrix;
#[path = "../../../src/mcp/weight_smallhcsn/model.rs"]
pub mod model;
#[path = "../../../src/mcp/weight_smallhcsn/physics.rs"]
pub mod physics;
#[path = "../../../src/mcp/weight_smallhcsn/trace.rs"]
pub mod trace;

#[path = "late_program_driver.rs"]
pub mod late_program_driver;
#[path = "trace_driver.rs"]
pub mod trace_driver;

pub fn sha(bytes: &[u8]) -> String {
	bound_io::sha(bytes)
}

// Preserve the complete ordered production declaration, including its wrapper and
// semantic contract, while separately binding the standalone compilation context.
// The sibling source-closure test rejects upstream additions, removals or reordering.
const PRODUCTION_SOURCES: &[(&str, &[u8])] = &[
	(
		"weight_smallhcsn.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn.rs"),
	),
	(
		"weight_smallhcsn/bound_io.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn/bound_io.rs"),
	),
	(
		"weight_smallhcsn/deadline.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn/deadline.rs"),
	),
	(
		"weight_smallhcsn/model.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn/model.rs"),
	),
	(
		"weight_smallhcsn/physics.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn/physics.rs"),
	),
	(
		"weight_smallhcsn/matrix.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn/matrix.rs"),
	),
	(
		"weight_smallhcsn/semantic.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn/semantic.rs"),
	),
	(
		"weight_smallhcsn/trace.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn/trace.rs"),
	),
	(
		"weight_smallhcsn/late_quote.rs",
		include_bytes!("../../../src/mcp/weight_smallhcsn/late_quote.rs"),
	),
];

const STANDALONE_SOURCES: &[(&str, &[u8])] = &[
	("src/lib.rs", include_bytes!("lib.rs")),
	("src/evaluator.rs", include_bytes!("evaluator.rs")),
	("src/trace_driver.rs", include_bytes!("trace_driver.rs")),
	(
		"src/late_program_driver.rs",
		include_bytes!("late_program_driver.rs"),
	),
	("src/main.rs", include_bytes!("main.rs")),
	("src/late_program.rs", include_bytes!("late_program.rs")),
	("Cargo.toml", include_bytes!("../Cargo.toml")),
	("Cargo.lock", include_bytes!("../Cargo.lock")),
];

/// Identity of this standalone evaluator, not the installed Runtime or a binary proof.
/// Bind named production and standalone source bytes with unambiguous length prefixes.
pub fn evaluator_identity() -> String {
	let mut bytes = b"hepta.smallhcsn.standalone-evaluator-source.v1\0".to_vec();
	for (name, source) in PRODUCTION_SOURCES.iter().chain(STANDALONE_SOURCES) {
		bytes.extend_from_slice(&(name.len() as u64).to_le_bytes());
		bytes.extend_from_slice(name.as_bytes());
		bytes.extend_from_slice(&(source.len() as u64).to_le_bytes());
		bytes.extend_from_slice(source);
	}
	sha(&bytes)
}

#[cfg(test)]
#[path = "evaluator_tests.rs"]
mod evaluator_tests;
#[cfg(test)]
#[path = "../../../src/mcp/weight_smallhcsn/late_quote_tests.rs"]
mod late_quote_tests;
#[cfg(test)]
#[path = "../../../src/mcp/weight_smallhcsn/trace_tests.rs"]
mod trace_tests;
