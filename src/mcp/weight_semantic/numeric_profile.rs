// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Explicit fused-tanh/terminal dispatch; this type grants no source or owner authority.
use anyhow::{bail, Result};
use hepta_renewal_exp235_terminal::{self as terminal, RawRow};
use sha2::{Digest, Sha256};

pub const LEGACY_GRAPH_PROFILE: &str = "hepta.renewal.complete-fixed-b-source-graph.v1";
pub const FUSED_TANH_EXP235_GRAPH_PROFILE: &str =
	"hepta.renewal.complete-fixed-b-source-graph.fused-tanh-exp235.v2";
pub const FUSED_TANH_ENCODER_ARITHMETIC: &str =
	"native-mass-bank-separate-products-numpy-2.3.5-pairwise85-plus-bias-compatible-tanh-fused-with-unfused-diagnostic";
pub const EXP235_SCORE_ARITHMETIC: &str =
	"separate-f64-products-fixed-numpy-2.3.5-pairwise49-then-exp235-terminal-trace19";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumericProfile {
	LegacyV1,
	FusedTanhExp235V2,
}
impl NumericProfile {
	pub fn from_graph_profile(profile: &str) -> Result<Self> {
		match profile {
			LEGACY_GRAPH_PROFILE => Ok(Self::LegacyV1),
			FUSED_TANH_EXP235_GRAPH_PROFILE => Ok(Self::FusedTanhExp235V2),
			_ => bail!("unsupported complete graph profile"),
		}
	}
	pub fn graph_profile(self) -> &'static str {
		match self {
			Self::LegacyV1 => LEGACY_GRAPH_PROFILE,
			Self::FusedTanhExp235V2 => FUSED_TANH_EXP235_GRAPH_PROFILE,
		}
	}
	/// Before encoder work, reject an inadmissible new-profile mode without evaluating exp.
	pub fn admit(self) -> Result<()> {
		if self == Self::FusedTanhExp235V2 {
			terminal::admitted_mxcsr()?;
		}
		Ok(())
	}
}

/// Consume all six words from the single qualified trace implementation.
/// No second sigmoid, subtraction, or fallback to host exp occurs here.
pub(super) fn exp235_scores(raw: [f64; 4]) -> Result<[f64; 6]> {
	let trace = terminal::trace(RawRow::from_words(raw.map(f64::to_bits))?)?;
	Ok(std::array::from_fn(|i| {
		f64::from_bits(trace.words()[13 + i])
	}))
}

/// Complete numerical source bodies and their local dependency manifests.
/// This is a source commitment, not an executable or observed-dispatch attestation.
pub fn math_sources() -> [(&'static str, &'static [u8]); 12] {
	[
		("src/mcp/weight_semantic/lib.rs", include_bytes!("lib.rs")),
		(
			"src/mcp/weight_semantic/complete_graph.rs",
			include_bytes!("complete_graph.rs"),
		),
		(
			"src/mcp/weight_semantic/numeric_profile.rs",
			include_bytes!("numeric_profile.rs"),
		),
		(
			"qualification/renewal_exp235_terminal_20261130/src/lib.rs",
			include_bytes!("../../../qualification/renewal_exp235_terminal_20261130/src/lib.rs"),
		),
		(
			"qualification/renewal_exp235_terminal_20261130/Cargo.toml",
			include_bytes!("../../../qualification/renewal_exp235_terminal_20261130/Cargo.toml"),
		),
		(
			"qualification/renewal_numpy_exp_compat_20261130/src/lib.rs",
			include_bytes!("../../../qualification/renewal_numpy_exp_compat_20261130/src/lib.rs"),
		),
		(
			"qualification/renewal_numpy_exp_compat_20261130/src/constants.rs",
			include_bytes!(
				"../../../qualification/renewal_numpy_exp_compat_20261130/src/constants.rs"
			),
		),
		(
			"qualification/renewal_numpy_exp_compat_20261130/Cargo.toml",
			include_bytes!("../../../qualification/renewal_numpy_exp_compat_20261130/Cargo.toml"),
		),
		(
			"qualification/renewal_numpy_tanh_compat_20261129/src/lib.rs",
			include_bytes!("../../../qualification/renewal_numpy_tanh_compat_20261129/src/lib.rs"),
		),
		(
			"qualification/renewal_numpy_tanh_compat_20261129/src/coefficients.rs",
			include_bytes!(
				"../../../qualification/renewal_numpy_tanh_compat_20261129/src/coefficients.rs"
			),
		),
		(
			"qualification/renewal_numpy_tanh_compat_20261129/Cargo.toml",
			include_bytes!("../../../qualification/renewal_numpy_tanh_compat_20261129/Cargo.toml"),
		),
		(
			"qualification/renewal_exact_envelope_20261129/Cargo.toml",
			include_bytes!("../../../qualification/renewal_exact_envelope_20261129/Cargo.toml"),
		),
	]
}
pub fn math_source_sha256() -> String {
	let mut digest = Sha256::new();
	digest.update(b"hepta.fused-tanh-exp235-complete-numeric-source.v2\0");
	for (name, bytes) in math_sources() {
		digest.update((name.len() as u64).to_le_bytes());
		digest.update(name.as_bytes());
		digest.update((bytes.len() as u64).to_le_bytes());
		digest.update(bytes);
	}
	digest
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
