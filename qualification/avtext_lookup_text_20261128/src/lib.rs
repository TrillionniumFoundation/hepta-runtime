// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed AVText lookup text kernel shared by the explicit CLI and typed runtime owner.
//! No filesystem authority, transaction, training or production route is provided here.

pub mod digest;
pub mod evaluator;
mod math;
pub mod profile;

// The qualification CLI retains its exact scalar-control expressions.
pub use math::{erff, gelu, log1pf, tanhf};

/// Compile-time source identity of the finite evaluator, separate from whole executable SHA.
pub fn source_identity() -> String {
	let bytes = [
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("digest.rs").as_slice(),
		include_bytes!("evaluator.rs").as_slice(),
		include_bytes!("profile.rs").as_slice(),
		include_bytes!("math/mod.rs").as_slice(),
		include_bytes!("math/erff.rs").as_slice(),
		include_bytes!("math/expf.rs").as_slice(),
		include_bytes!("math/expm1f.rs").as_slice(),
		include_bytes!("math/log1pf.rs").as_slice(),
		include_bytes!("math/tanhf.rs").as_slice(),
		include_bytes!("../Cargo.toml").as_slice(),
	]
	.concat();
	digest::hex(&digest::sha256(&bytes))
}
