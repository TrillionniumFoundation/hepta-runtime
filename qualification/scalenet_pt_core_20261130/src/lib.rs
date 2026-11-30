// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed ScaleNet PT byte core. No pickle execution, model computation or write authority.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

mod zip;

pub const PROFILE: &str = "hepta.scalenet.four-storage.research.v1";
pub const PROPOSAL_WORDS: usize = 3264;
pub const PROPOSAL_BYTES: usize = PROPOSAL_WORDS * 4;
const SELECTED: [&str; 4] = ["center", "head.0.weight", "head.1.weight", "head.2.weight"];
const COUNTS: [usize; 4] = [192, 1024, 1024, 1024];

pub fn sha(bytes: &[u8]) -> String {
	const HEX: &[u8; 16] = b"0123456789abcdef";
	let mut result = String::with_capacity(64);
	for byte in Sha256::digest(bytes).iter().copied() {
		result.push(char::from(HEX[usize::from(byte >> 4)]));
		result.push(char::from(HEX[usize::from(byte & 15)]));
	}
	result
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MemberPin {
	name: String,
	bytes: usize,
	sha256: String,
	local_header_offset: usize,
	payload_offset: usize,
	flags: u16,
	crc32: u32,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TensorPin {
	name: String,
	dtype: String,
	shape: Vec<usize>,
	stride: Vec<usize>,
	storage_key: String,
	storage_offset_words: usize,
	storage_words: usize,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LayoutPin {
	archive_prefix: String,
	members: Vec<MemberPin>,
	tensors: Vec<TensorPin>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProfilePin {
	name: String,
	checkpoint_bytes: usize,
	checkpoint_sha256: String,
	pickle_sha256: String,
	layout: Option<LayoutPin>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginalProfiles {
	schema: String,
	status: String,
	profiles: Vec<ProfilePin>,
}

#[derive(Clone)]
struct Source {
	original: Vec<u8>,
	pin: ProfilePin,
	selected: Vec<zip::Member>,
	original_authorized_profile: bool,
}
/// Only the fixed original whole-file and complete compiled layout can construct this type.
pub struct OriginalSource(Source);
/// Separate type: a caller-supplied public fixture description never constructs OriginalSource.
pub struct PublicFixtureSource(Source);
struct Prepared {
	original: Vec<u8>,
	candidate: Vec<u8>,
	receipt: Value,
}
/// Does not grant publication or model adoption. The existing Runtime owner must still admit it.
pub struct PreparedOriginal(Prepared);
/// Deliberately incompatible with PreparedOriginal and any future original-source trial API.
pub struct PreparedPublicFixture(Prepared);

fn original_profiles() -> Result<OriginalProfiles> {
	let pins: OriginalProfiles = serde_json::from_str(include_str!("original_profiles.json"))?;
	ensure!(
		pins.schema == "hepta.scalenet.original-pt-layout.v1" && pins.profiles.len() == 2,
		"fixed original profile inventory"
	);
	ensure!(
		pins.status == "AWAITING_INDEPENDENT_COMPLETE_LAYOUT"
			|| pins.status == "FROZEN_COMPLETE_LAYOUT",
		"unknown original layout qualification state"
	);
	Ok(pins)
}
fn valid_sha(word: &str) -> bool {
	word.len() == 64
		&& word
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn admit(parent: &[u8], pin: ProfilePin, original_authorized_profile: bool) -> Result<Source> {
	ensure!(
		(1..=zip::MAX_BYTES).contains(&parent.len())
			&& parent.len() == pin.checkpoint_bytes
			&& valid_sha(&pin.checkpoint_sha256)
			&& sha(parent) == pin.checkpoint_sha256,
		"complete original file identity differs"
	);
	let layout = pin
		.layout
		.as_ref()
		.context("complete independently bound storage layout is pending")?;
	ensure!(
		layout.members.len() == zip::MEMBERS && layout.tensors.len() == 30,
		"exact 36-member and 30-tensor mapping required"
	);
	ensure!(
		!layout.archive_prefix.is_empty()
			&& layout.archive_prefix.len() <= 128
			&& layout
				.archive_prefix
				.bytes()
				.all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
		"fixed archive prefix"
	);
	let members = zip::parse(parent)?;
	let by_name: BTreeMap<_, _> = members
		.iter()
		.map(|member| (member.name.as_str(), member))
		.collect();
	let mut mapped = BTreeSet::new();
	for p in &layout.members {
		let member = by_name
			.get(p.name.as_str())
			.context("pinned member absent")?;
		ensure!(mapped.insert(p.name.as_str()), "duplicate pinned member");
		ensure!(
			p.bytes == member.payload.len()
				&& p.payload_offset == member.payload.start
				&& p.local_header_offset == member.local
				&& p.flags == member.flags
				&& p.crc32 == member.crc
				&& valid_sha(&p.sha256)
				&& sha(&parent[member.payload.clone()]) == p.sha256,
			"complete member pin differs"
		);
	}
	let prefix = &layout.archive_prefix;
	let pickle = by_name
		.get(format!("{prefix}/data.pkl").as_str())
		.context("fixed pickle absent")?;
	ensure!(
		sha(&parent[pickle.payload.clone()]) == pin.pickle_sha256,
		"fixed pickle digest differs"
	);
	let order = by_name
		.get(format!("{prefix}/byteorder").as_str())
		.context("byteorder absent")?;
	ensure!(
		&parent[order.payload.clone()] == b"little",
		"only little-endian PT storage"
	);
	let storage_members: Vec<_> = members
		.iter()
		.filter(|member| member.name.starts_with(&format!("{prefix}/data/")))
		.collect();
	ensure!(
		storage_members.len() == 30,
		"exactly thirty storage members"
	);
	let mut tensor_names = BTreeSet::new();
	for tensor in &layout.tensors {
		ensure!(
			tensor_names.insert(tensor.name.as_str()),
			"duplicate tensor mapping"
		);
		ensure!(
			!tensor.storage_key.is_empty()
				&& tensor.storage_key.len() <= 10
				&& tensor.storage_key.bytes().all(|b| b.is_ascii_digit()),
			"bounded decimal storage key"
		);
		ensure!(
			by_name.contains_key(format!("{prefix}/data/{}", tensor.storage_key).as_str()),
			"mapped storage absent"
		);
	}
	let mut selected = Vec::new();
	let mut selected_keys = BTreeSet::new();
	for (index, name) in SELECTED.iter().enumerate() {
		let tensor = layout
			.tensors
			.iter()
			.find(|t| t.name == *name)
			.context("selected tensor absent")?;
		let shape = if index == 0 {
			vec![3, 64]
		} else {
			vec![16, 64]
		};
		ensure!(
			tensor.dtype == "F32"
				&& tensor.shape == shape
				&& tensor.stride == [64, 1]
				&& tensor.storage_offset_words == 0
				&& tensor.storage_words == COUNTS[index]
				&& selected_keys.insert(tensor.storage_key.as_str()),
			"selected tensor dtype, shape, contiguous complete storage or alias differs"
		);
		ensure!(
			layout
				.tensors
				.iter()
				.filter(|t| t.storage_key == tensor.storage_key)
				.count() == 1,
			"selected storage aliases another mapped tensor"
		);
		let member = (**by_name
			.get(format!("{prefix}/data/{}", tensor.storage_key).as_str())
			.context("selected storage missing")?)
		.clone();
		ensure!(
			member.payload.len() == COUNTS[index] * 4,
			"selected storage byte length differs"
		);
		finite_words(&parent[member.payload.clone()])?;
		selected.push(member);
	}
	Ok(Source {
		original: parent.to_vec(),
		pin,
		selected,
		original_authorized_profile,
	})
}

pub fn admit_original(parent: &[u8]) -> Result<OriginalSource> {
	ensure!(
		parent.len() == 4_200_045,
		"fixed original PT byte length differs"
	);
	let digest = sha(parent);
	let pins = original_profiles()?;
	let pin = pins
		.profiles
		.into_iter()
		.find(|p| p.checkpoint_sha256 == digest)
		.context("not one of the two fixed original ScaleNet parents")?;
	Ok(OriginalSource(admit(parent, pin, true)?))
}
/// Public, manufactured test inputs only. This cannot yield original-source authority.
pub fn admit_public_fixture(parent: &[u8], descriptor: &[u8]) -> Result<PublicFixtureSource> {
	ensure!(descriptor.len() <= 64 * 1024, "fixture descriptor cap");
	let pin: ProfilePin = serde_json::from_slice(descriptor)?;
	ensure!(
		pin.name == "PUBLIC_MANUFACTURED_ONLY",
		"only explicit public fixture scope"
	);
	let digest = sha(parent);
	ensure!(
		!original_profiles()?
			.profiles
			.iter()
			.any(|p| p.checkpoint_sha256 == digest),
		"original private model cannot enter the public fixture path"
	);
	Ok(PublicFixtureSource(admit(parent, pin, false)?))
}
fn finite_words(bytes: &[u8]) -> Result<()> {
	ensure!(bytes.len().is_multiple_of(4), "complete F32 words required");
	for word in bytes.chunks_exact(4) {
		ensure!(
			f32::from_le_bytes(word.try_into()?).is_finite(),
			"non-finite F32 proposal or original"
		);
	}
	Ok(())
}
fn prepare(source: &Source, proposal: &[u8]) -> Result<Prepared> {
	ensure!(
		proposal.len() == PROPOSAL_BYTES,
		"exactly 3264 F32 words in fixed four-tensor order"
	);
	finite_words(proposal)?;
	let mut candidate = source.original.clone();
	let mut allowed = Vec::new();
	let mut storage_receipts = Vec::new();
	let mut cursor = 0;
	for (index, member) in source.selected.iter().enumerate() {
		let length = COUNTS[index] * 4;
		let replacement = &proposal[cursor..cursor + length];
		let crc = crc32fast::hash(replacement);
		candidate[member.payload.clone()].copy_from_slice(replacement);
		allowed.push((member.payload.start, length));
		for &at in &member.crc_fields {
			candidate[at..at + 4].copy_from_slice(&crc.to_le_bytes());
			allowed.push((at, 4));
		}
		storage_receipts.push(json!({
			"tensor":SELECTED[index],"words":COUNTS[index],"member":member.name,
			"original_sha256":sha(&source.original[member.payload.clone()]),
			"proposal_sha256":sha(replacement),"payload_offset":member.payload.start,
			"crc_fields":member.crc_fields,"original_crc32":member.crc,"candidate_crc32":crc,
		}));
		cursor += length;
	}
	allowed.sort_unstable();
	let mut at = 0;
	for &(start, length) in &allowed {
		ensure!(
			start >= at && candidate[at..start] == source.original[at..start],
			"overlap or protected byte changed"
		);
		at = start
			.checked_add(length)
			.context("allowed extent overflow")?;
	}
	ensure!(
		candidate[at..] == source.original[at..],
		"protected trailing bytes changed"
	);
	let observed = zip::parse(&candidate)?;
	ensure!(observed.len() == zip::MEMBERS, "candidate ZIP reread");
	let original_map: BTreeMap<_, _> = zip::parse(&source.original)?
		.into_iter()
		.map(|m| (m.name.clone(), m))
		.collect();
	for member in &observed {
		let old = original_map
			.get(&member.name)
			.context("candidate member identity changed")?;
		ensure!(
			member.local == old.local
				&& member.payload == old.payload
				&& member.flags == old.flags
				&& member.central == old.central,
			"candidate ZIP layout changed"
		);
	}
	let changed = source
		.original
		.iter()
		.zip(&candidate)
		.filter(|(a, b)| a != b)
		.count();
	let receipt = json!({
		"schema":"hepta.scalenet.fixed-pt-byte-preparation.v1","profile":PROFILE,
		"source_profile":source.pin.name,"original_source_hash_and_fixed_layout_authenticated":source.original_authorized_profile,
		"public_fixture_only":!source.original_authorized_profile,
		"parent_sha256":source.pin.checkpoint_sha256,"parent_bytes":source.original.len(),
		"candidate_sha256":sha(&candidate),"proposal_sha256":sha(proposal),
		"pickle_sha256":source.pin.pickle_sha256,"zip_members":zip::MEMBERS,
		"mapped_tensors":30,"edited_tensor_count":4,"proposal_f32_words":PROPOSAL_WORDS,
		"changed_byte_count":changed,"exact_no_op":changed==0,
		"storage_receipts":storage_receipts,"allowed_changed_ranges":allowed,
		"all_other_bytes_identical":true,"all_member_crc_reread":true,
		"pickle_and_metadata_bytes_unchanged":true,
		"proposal_provenance":"external_closed_form_research_claim_not_authenticated",
		"native_cca_or_ndu_optimizer_executed":false,"pickle_executed":false,
		"complete_torch_state_load_performed_by_core":false,
		"root_owner_or_effect_fence_admitted":false,"candidate_published":false,
		"mandatory_inverse_executed_by_core":false,"mutation_authority_granted":false,
		"model_forwards":0,"gradient_calls":0,"quality_measured":false,"promotion":false,
		"root_generic_1024_limit_changed":false,
		"implementation_hash_scope":"these byte-core source files and fixed profile document only",
		"implementation_sha256":sha([include_bytes!("lib.rs").as_slice(),include_bytes!("zip.rs").as_slice(),
			include_bytes!("original_profiles.json").as_slice()].concat().as_slice()),
	});
	Ok(Prepared {
		original: source.original.clone(),
		candidate,
		receipt,
	})
}
pub fn prepare_original(source: &OriginalSource, proposal: &[u8]) -> Result<PreparedOriginal> {
	Ok(PreparedOriginal(prepare(&source.0, proposal)?))
}
pub fn prepare_public_fixture(
	source: &PublicFixtureSource,
	proposal: &[u8],
) -> Result<PreparedPublicFixture> {
	Ok(PreparedPublicFixture(prepare(&source.0, proposal)?))
}
macro_rules! output_accessors {
	($ty:ty) => {
		impl $ty {
			pub fn original_bytes(&self) -> &[u8] {
				&self.0.original
			}
			pub fn candidate_bytes(&self) -> &[u8] {
				&self.0.candidate
			}
			pub fn receipt(&self) -> &Value {
				&self.0.receipt
			}
		}
	};
}
output_accessors!(PreparedOriginal);
output_accessors!(PreparedPublicFixture);

#[cfg(test)]
mod tests;
