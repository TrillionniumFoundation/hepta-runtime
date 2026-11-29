// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed cached-prefix Laya scorer3 qualification; no encoder or weight publication.
#![forbid(unsafe_code)]

#[path = "../../avtext_lookup_text_20261128/src/digest.rs"]
pub mod digest;
pub mod evaluator;
pub mod file_io;
pub mod profile;

pub type Result<T> = std::result::Result<T, String>;

/// Includes the actual CLI and file admission, not only the arithmetic module.
pub fn source_identity() -> String {
	let raw = [
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("evaluator.rs").as_slice(),
		include_bytes!("file_io.rs").as_slice(),
		include_bytes!("profile.rs").as_slice(),
		include_bytes!("main.rs").as_slice(),
		include_bytes!("../../avtext_lookup_text_20261128/src/digest.rs").as_slice(),
		include_bytes!("../Cargo.toml").as_slice(),
		include_bytes!("../Cargo.lock").as_slice(),
	]
	.concat();
	digest::hex(&digest::sha256(&raw))
}
