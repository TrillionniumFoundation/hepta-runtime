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
//! Fixed ScaleNet byte verification. No request may construct an original-source capability.
use anyhow::{ensure, Context, Result};
use serde_json::Value;

#[allow(dead_code)]
#[path = "../../qualification/scalenet_pt_core_20261130/src/lib.rs"]
mod fixed;

pub(in crate::mcp) const MAX_PT: usize = 8 * 1024 * 1024;
pub(in crate::mcp) const PROPOSAL_BYTES: usize = 3264 * 4;

/// Sealed bytes only. This is neither a compiled Plan nor a permission to publish.
pub(in crate::mcp) struct ResearchProposal {
	parent: Vec<u8>,
	candidate: Vec<u8>,
	binding: Value,
}

impl ResearchProposal {
	pub(in crate::mcp) fn parent(&self) -> &[u8] {
		&self.parent
	}
	pub(in crate::mcp) fn candidate(&self) -> &[u8] {
		&self.candidate
	}
	pub(in crate::mcp) fn binding(&self) -> &Value {
		&self.binding
	}
}

pub(in crate::mcp) fn implementation() -> String {
	fixed::sha(
		[
			include_bytes!("weight_scalenet_pt.rs").as_slice(),
			include_bytes!("../../qualification/scalenet_pt_core_20261130/src/lib.rs").as_slice(),
			include_bytes!("../../qualification/scalenet_pt_core_20261130/src/zip.rs").as_slice(),
			include_bytes!(
				"../../qualification/scalenet_pt_core_20261130/src/original_profiles.json"
			)
			.as_slice(),
		]
		.concat()
		.as_slice(),
	)
}

pub(in crate::mcp) fn prepare(parent: &[u8], proposal: &[u8]) -> Result<ResearchProposal> {
	let source = fixed::admit_original(parent)?;
	let bytes = fixed::prepare_original(&source, proposal)?;
	let mut binding = bytes.receipt().clone();
	binding["runtime_byte_verifier_sha256"] = Value::String(implementation());
	Ok(ResearchProposal {
		parent: bytes.original_bytes().to_vec(),
		candidate: bytes.candidate_bytes().to_vec(),
		binding,
	})
}

#[cfg(test)]
pub(in crate::mcp) fn fixture(
	parent: &[u8],
	descriptor: &[u8],
	proposal: &[u8],
) -> Result<ResearchProposal> {
	let source = fixed::admit_public_fixture(parent, descriptor)?;
	let bytes = fixed::prepare_public_fixture(&source, proposal)?;
	let mut binding = bytes.receipt().clone();
	binding["runtime_byte_verifier_sha256"] = Value::String(implementation());
	binding["manufactured_fixture_descriptor"] = serde_json::from_slice(descriptor)?;
	Ok(ResearchProposal {
		parent: bytes.original_bytes().to_vec(),
		candidate: bytes.candidate_bytes().to_vec(),
		binding,
	})
}

pub(in crate::mcp) fn original(backup: &[u8], expected: &Value) -> Result<Vec<u8>> {
	ensure!(
		backup.len() <= MAX_PT
			&& expected["parent_bytes"].as_u64() == Some(backup.len() as u64)
			&& expected["parent_sha256"] == fixed::sha(backup)
			&& expected["runtime_byte_verifier_sha256"] == implementation(),
		"reserved original PT identity or byte verifier changed"
	);
	#[cfg(test)]
	if expected["public_fixture_only"] == true {
		let descriptor = serde_json::to_vec(&expected["manufactured_fixture_descriptor"])?;
		let _ = fixed::admit_public_fixture(backup, &descriptor)?;
		return Ok(backup.to_vec());
	}
	let _ = fixed::admit_original(backup)?;
	ensure!(
		expected["original_source_hash_and_fixed_layout_authenticated"] == true
			&& expected["public_fixture_only"] == false,
		"fixed original ScaleNet source required"
	);
	Ok(backup.to_vec())
}

pub(in crate::mcp) fn verify_inverse(
	backup: &[u8],
	candidate: &[u8],
	expected: &Value,
) -> Result<Vec<u8>> {
	let original = original(backup, expected)?;
	ensure!(
		candidate.len() == backup.len() && expected["candidate_sha256"] == fixed::sha(candidate),
		"complete candidate PT identity differs"
	);
	let rows = expected["storage_receipts"]
		.as_array()
		.context("four storage receipts")?;
	ensure!(rows.len() == 4, "fixed four-storage transform");
	let mut proposal = Vec::with_capacity(PROPOSAL_BYTES);
	for (row, words) in rows.iter().zip([192usize, 1024, 1024, 1024]) {
		let at = usize::try_from(row["payload_offset"].as_u64().context("storage offset")?)?;
		let end = at
			.checked_add(words * 4)
			.context("storage extent overflow")?;
		ensure!(
			row["words"].as_u64() == Some(words as u64),
			"fixed storage word count"
		);
		proposal.extend_from_slice(
			candidate
				.get(at..end)
				.context("storage outside candidate")?,
		);
	}
	#[cfg(test)]
	let rebuilt = if expected["public_fixture_only"] == true {
		fixture(
			backup,
			&serde_json::to_vec(&expected["manufactured_fixture_descriptor"])?,
			&proposal,
		)?
	} else {
		prepare(backup, &proposal)?
	};
	#[cfg(not(test))]
	let rebuilt = prepare(backup, &proposal)?;
	ensure!(
		rebuilt.candidate() == candidate && rebuilt.binding() == expected,
		"independent fixed transform or every protected PT byte differs"
	);
	Ok(original)
}

#[cfg(test)]
#[path = "weight_scalenet_pt_fixture.rs"]
pub(in crate::mcp) mod test_fixture;
