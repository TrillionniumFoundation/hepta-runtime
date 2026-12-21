// Copyright 2026 Muvon Un Limited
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

//! Standalone readback verifier for one SHA-pinned historical native owner archive.
//! This does not execute hepta-runtime::read_cohort, publish an artifact, or load a model.
//! Schema contract: hepta-runtime b87cddaffb3afe1d7c9d854a77f9d74af7e6a0d8.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
	collections::{BTreeMap, BTreeSet},
	fs,
	path::Path,
};

pub type Result<T> = std::result::Result<T, String>;
fn need(ok: bool, code: &str) -> Result<()> {
	if ok {
		Ok(())
	} else {
		Err(code.to_owned())
	}
}
pub fn sha(bytes: &[u8]) -> String {
	hex::encode(Sha256::digest(bytes))
}
fn is_sha(s: &str) -> bool {
	s.len() == 64
		&& s.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
	v.get(key)
		.and_then(Value::as_str)
		.ok_or_else(|| "STRING_FIELD".to_owned())
}
fn word(s: &str) -> Result<Vec<u8>> {
	need(
		s.len() == 8
			&& s.bytes()
				.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
		"F32_WORD",
	)?;
	let v = hex::decode(s).map_err(|_| "F32_WORD".to_owned())?;
	let bits = u32::from_le_bytes(v.as_slice().try_into().map_err(|_| "F32_WORD".to_owned())?);
	need((bits >> 23) & 255 != 255, "NONFINITE_WORD")?;
	Ok(v)
}

/// Duplicate JSON keys, including nested keys, are rejected before typed decoding.
pub fn unique_json(raw: &[u8]) -> Result<Value> {
	use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
	struct Seed;
	impl<'de> DeserializeSeed<'de> for Seed {
		type Value = Value;
		fn deserialize<D: de::Deserializer<'de>>(
			self,
			d: D,
		) -> std::result::Result<Value, D::Error> {
			d.deserialize_any(Visit)
		}
	}
	struct Visit;
	impl<'de> Visitor<'de> for Visit {
		type Value = Value;
		fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
			f.write_str("unique JSON")
		}
		fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Value, E> {
			Ok(Value::Bool(v))
		}
		fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Value, E> {
			Ok(v.into())
		}
		fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Value, E> {
			Ok(v.into())
		}
		fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Value, E> {
			serde_json::Number::from_f64(v)
				.map(Value::Number)
				.ok_or_else(|| E::custom("NONFINITE_JSON"))
		}
		fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Value, E> {
			Ok(v.into())
		}
		fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Value, E> {
			Ok(v.into())
		}
		fn visit_none<E: de::Error>(self) -> std::result::Result<Value, E> {
			Ok(Value::Null)
		}
		fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
			Ok(Value::Null)
		}
		fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
			let mut out = Vec::new();
			while let Some(v) = a.next_element_seed(Seed)? {
				out.push(v);
			}
			Ok(Value::Array(out))
		}
		fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
			let mut out = serde_json::Map::new();
			while let Some(k) = a.next_key::<String>()? {
				if out.contains_key(&k) {
					return Err(de::Error::custom("DUPLICATE_JSON_KEY"));
				}
				out.insert(k, a.next_value_seed(Seed)?);
			}
			Ok(Value::Object(out))
		}
	}
	let mut d = serde_json::Deserializer::from_slice(raw);
	let v = Seed
		.deserialize(&mut d)
		.map_err(|_| "JSON_UNIQUE".to_owned())?;
	d.end().map_err(|_| "JSON_TRAILING".to_owned())?;
	Ok(v)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
	pub code_sha256: String,
	pub tensor_map_sha256: String,
	pub data_manifest_sha256: String,
	pub objective_sha256: String,
	pub dependency_manifest_sha256: String,
}
impl Identity {
	fn validate(&self) -> Result<()> {
		need(
			[
				&self.code_sha256,
				&self.tensor_map_sha256,
				&self.data_manifest_sha256,
				&self.objective_sha256,
				&self.dependency_manifest_sha256,
			]
			.iter()
			.all(|s| is_sha(s)),
			"OWNER_IDENTITY",
		)
	}
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExactEdit {
	pub index: u64,
	pub expected_hex: String,
	pub replacement_hex: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
	tensor_name: String,
	edits: Vec<ExactEdit>,
	maximum_update_l2_norm: f64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	request_id: String,
	path: String,
	expected_sha256: String,
	identity: Identity,
	members: Vec<Member>,
	maximum_update_l2_norm: f64,
	training: Value,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ByteChange {
	pub index: u64,
	pub file_offset: u64,
	pub expected_hex: String,
	pub replacement_hex: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TensorPatch {
	tensor_name: String,
	dtype: String,
	tensor_file_offset: u64,
	tensor_byte_length: u64,
	source_size_bytes: u64,
	changes: Vec<ByteChange>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	artifact_id: String,
	request: Request,
	source_size_bytes: u64,
	target_sha256: String,
	patches: Vec<TensorPatch>,
	global_budget: Value,
	member_budgets: Vec<Value>,
	parent_artifact_id: Option<String>,
	restored_source_sha256: Option<String>,
	changed_bytes: u64,
	hia_patch: Value,
}
#[derive(Clone, Serialize)]
pub struct CompleteMember {
	pub tensor_name: String,
	pub dtype: String,
	pub shape: Vec<u64>,
	pub data_offsets: [u64; 2],
	pub tensor_file_offset: u64,
	pub tensor_byte_length: u64,
	pub source_size_bytes: u64,
	pub request_edits: Vec<ExactEdit>,
	pub verified_changes: Vec<ByteChange>,
}
#[derive(Serialize)]
struct Projection {
	schema: &'static str,
	artifact_id: String,
	request_id: String,
	manifest_sha256: String,
	source_sha256: String,
	target_sha256: String,
	source_size_bytes: u64,
	identity: Identity,
	members: Vec<CompleteMember>,
	restoration_of: Option<String>,
	restored_source_sha256: Option<String>,
	production_eligible: bool,
	model_quality_proven: bool,
	live_owner_read_cohort_executed: bool,
}
/// Cannot be constructed by a caller supplying a tensor subset.
pub struct VerifiedProjection(Projection);
#[derive(Serialize)]
pub struct ScopeOwnerInput {
	source_sha256: String,
	target_sha256: String,
	edited_tensors: Vec<String>,
	identity: Identity,
}
impl VerifiedProjection {
	pub fn for_scope(
		&self,
		expected: &Identity,
		declared_members: &[String],
	) -> Result<ScopeOwnerInput> {
		expected.validate()?;
		need(&self.0.identity == expected, "OWNER_CONTEXT_MISMATCH")?;
		let full: BTreeSet<_> = self
			.0
			.members
			.iter()
			.map(|m| m.tensor_name.clone())
			.collect();
		let declared: BTreeSet<_> = declared_members.iter().cloned().collect();
		need(
			declared.len() == declared_members.len() && declared == full,
			"OWNER_MEMBER_SET_MISMATCH",
		)?;
		Ok(ScopeOwnerInput {
			source_sha256: self.0.source_sha256.clone(),
			target_sha256: self.0.target_sha256.clone(),
			edited_tensors: full.into_iter().collect(),
			identity: self.0.identity.clone(),
		})
	}
}

fn header(data: &[u8]) -> Result<(usize, Value)> {
	need(data.len() >= 8, "HEADER_LENGTH")?;
	let n = u64::from_le_bytes(
		data[..8]
			.try_into()
			.map_err(|_| "HEADER_LENGTH".to_owned())?,
	);
	let end = 8usize
		.checked_add(usize::try_from(n).map_err(|_| "HEADER_LENGTH".to_owned())?)
		.ok_or_else(|| "HEADER_LENGTH".to_owned())?;
	need(end <= data.len(), "HEADER_LENGTH")?;
	let value = unique_json(&data[8..end])?;
	need(value.is_object(), "HEADER_OBJECT")?;
	Ok((end, value))
}
fn descriptors(m: &Manifest, source: &[u8], output: &[u8]) -> Result<Vec<CompleteMember>> {
	need(
		m.schema == "hepta.weight.native-cohort.v1",
		"MANIFEST_SCHEMA",
	)?;
	need(
		m.artifact_id.starts_with("wc1_") && is_sha(&m.artifact_id[4..]),
		"ARTIFACT_ID",
	)?;
	need(
		is_sha(&m.request.request_id)
			&& is_sha(&m.request.expected_sha256)
			&& is_sha(&m.target_sha256),
		"IDENTITY_FORMAT",
	)?;
	m.request.identity.validate()?;
	need(
		m.source_size_bytes == source.len() as u64 && source.len() == output.len(),
		"MODEL_SIZE",
	)?;
	need(sha(source) == m.request.expected_sha256, "SOURCE_SHA")?;
	need(sha(output) == m.target_sha256, "TARGET_SHA")?;
	need(
		m.request.training == json!({"policy":"inference_only"}),
		"TRAINING_CONTRACT",
	)?;
	need(
		m.request.maximum_update_l2_norm.is_finite() && m.request.maximum_update_l2_norm >= 0.0,
		"GLOBAL_BUDGET",
	)?;
	need((1..=32).contains(&m.request.members.len()), "MEMBER_COUNT")?;
	let requested: BTreeSet<_> = m
		.request
		.members
		.iter()
		.map(|x| x.tensor_name.as_str())
		.collect();
	let patched: BTreeSet<_> = m.patches.iter().map(|x| x.tensor_name.as_str()).collect();
	need(
		requested.len() == m.request.members.len()
			&& patched.len() == m.patches.len()
			&& requested == patched,
		"COMPLETE_MEMBER_SET",
	)?;
	need(
		m.member_budgets.len() == requested.len(),
		"MEMBER_BUDGET_COUNT",
	)?;
	let (begin, h) = header(source)?;
	let (end, h2) = header(output)?;
	need(
		begin == end && source[..begin] == output[..end] && h == h2,
		"HEADER_UNCHANGED",
	)?;
	let mut reconstructed = source.to_vec();
	let mut complete = Vec::new();
	let mut words = 0usize;
	for (member_index, req) in m.request.members.iter().enumerate() {
		need(
			!req.tensor_name.is_empty() && !req.edits.is_empty(),
			"EMPTY_MEMBER",
		)?;
		need(
			req.maximum_update_l2_norm.is_finite() && req.maximum_update_l2_norm >= 0.0,
			"MEMBER_BUDGET",
		)?;
		let budget = &m.member_budgets[member_index];
		need(
			budget["elements_checked"] == req.edits.len() as u64
				&& budget["within_budget"] == true
				&& budget["maximum_update_l2_norm"] == json!(req.maximum_update_l2_norm),
			"MEMBER_BUDGET_BINDING",
		)?;
		let patch = m
			.patches
			.iter()
			.find(|p| p.tensor_name == req.tensor_name)
			.ok_or_else(|| "MISSING_PATCH".to_owned())?;
		let d = h
			.get(&req.tensor_name)
			.ok_or_else(|| "MISSING_DESCRIPTOR".to_owned())?;
		need(
			d["dtype"] == "F32" && patch.dtype == "F32",
			"SUPPORTED_DTYPE_F32",
		)?;
		let shape: Vec<u64> =
			serde_json::from_value(d["shape"].clone()).map_err(|_| "SHAPE".to_owned())?;
		let offsets: [u64; 2] =
			serde_json::from_value(d["data_offsets"].clone()).map_err(|_| "OFFSETS".to_owned())?;
		let elements = shape
			.iter()
			.try_fold(1u64, |a, x| a.checked_mul(*x))
			.ok_or_else(|| "SHAPE_OVERFLOW".to_owned())?;
		let length = elements
			.checked_mul(4)
			.ok_or_else(|| "SIZE_OVERFLOW".to_owned())?;
		need(
			offsets[0] <= offsets[1] && offsets[1] - offsets[0] == length,
			"DESCRIPTOR_LENGTH",
		)?;
		let start = (begin as u64)
			.checked_add(offsets[0])
			.ok_or_else(|| "OFFSET_OVERFLOW".to_owned())?;
		let stop = start
			.checked_add(length)
			.ok_or_else(|| "OFFSET_OVERFLOW".to_owned())?;
		need(stop <= source.len() as u64, "DESCRIPTOR_BOUNDS")?;
		need(
			patch.tensor_file_offset == start
				&& patch.tensor_byte_length == length
				&& patch.source_size_bytes == source.len() as u64,
			"PATCH_DESCRIPTOR",
		)?;
		let ri: BTreeSet<_> = req.edits.iter().map(|e| e.index).collect();
		let pi: BTreeSet<_> = patch.changes.iter().map(|e| e.index).collect();
		need(
			ri.len() == req.edits.len() && pi.len() == patch.changes.len() && ri == pi,
			"COMPLETE_EDIT_SET",
		)?;
		for e in &req.edits {
			need(e.index < elements, "INDEX_BOUNDS")?;
			let ch = patch
				.changes
				.iter()
				.find(|x| x.index == e.index)
				.ok_or_else(|| "MISSING_CHANGE".to_owned())?;
			let off = start + e.index * 4;
			need(
				ch.file_offset == off
					&& ch.expected_hex == e.expected_hex
					&& ch.replacement_hex == e.replacement_hex,
				"EDIT_AGREEMENT",
			)?;
			let old = word(&e.expected_hex)?;
			let new = word(&e.replacement_hex)?;
			let off = usize::try_from(off).map_err(|_| "OFFSET_OVERFLOW".to_owned())?;
			need(
				source[off..off + 4] == old && output[off..off + 4] == new,
				"EXACT_ELEMENT_BYTES",
			)?;
			reconstructed[off..off + 4].copy_from_slice(&new);
			words += 1;
		}
		complete.push(CompleteMember {
			tensor_name: req.tensor_name.clone(),
			dtype: patch.dtype.clone(),
			shape,
			data_offsets: offsets,
			tensor_file_offset: start,
			tensor_byte_length: length,
			source_size_bytes: m.source_size_bytes,
			request_edits: req.edits.clone(),
			verified_changes: patch.changes.clone(),
		});
	}
	need((1..=1024).contains(&words), "EDIT_COUNT")?;
	need(reconstructed == output, "UNDECLARED_BYTE_CHANGE")?;
	let changed = source.iter().zip(output).filter(|(a, b)| a != b).count() as u64;
	need(changed == m.changed_bytes, "CHANGED_BYTE_COUNT")?;
	need(
		m.global_budget["within_budget"] == true
			&& m.global_budget["elements_checked"] == words as u64
			&& m.global_budget["maximum_update_l2_norm"] == json!(m.request.maximum_update_l2_norm),
		"OWNER_BUDGET_RECEIPT",
	)?;
	Ok(complete)
}
fn verify_journal(m: &Manifest, manifest_sha: &str, intent: &Value, outcome: &Value) -> Result<()> {
	need(
		intent["schema"] == "hepta.weight.cohort-intent.v1",
		"INTENT_SCHEMA",
	)?;
	need(
		intent["artifact_id"] == m.artifact_id && intent["manifest_sha256"] == manifest_sha,
		"INTENT_IDENTITY",
	)?;
	need(
		is_sha(string(intent, "request_digest")?),
		"INTENT_REQUEST_DIGEST",
	)?;
	need(
		outcome["schema"] == "hepta.weight.cohort-outcome.v1"
			&& outcome["intent"] == *intent
			&& outcome["target_sha256"] == m.target_sha256
			&& outcome["all_members_verified"] == true,
		"OUTCOME_IDENTITY",
	)
}
fn verify_call(m: &Manifest, call: &Value) -> Result<()> {
	need(call["response"]["isError"] == false, "OWNER_RESPONSE")?;
	let raw = call["response"]["content"][0]["text"]
		.as_str()
		.ok_or_else(|| "OWNER_RESPONSE_TEXT".to_owned())?;
	need(
		unique_json(raw.as_bytes())? == call["parsed"],
		"RETURNED_RESPONSE_AGREEMENT",
	)?;
	let r = &call["parsed"];
	need(
		r["artifact_id"] == m.artifact_id
			&& r["sha256"] == m.target_sha256
			&& r["source_sha256"] == m.request.expected_sha256,
		"RETURNED_IDENTITY",
	)?;
	need(
		r["members"] == m.request.members.len() as u64
			&& r["changed_bytes"] == m.changed_bytes
			&& r["all_members_verified"] == true,
		"RETURNED_MEMBER_COUNTS",
	)?;
	for key in [
		"source_modified",
		"incumbent_pointer_modified",
		"behavior_evaluated",
		"production_eligible",
	] {
		need(r[key] == false, "NO_LIVE_OR_QUALITY_AUTHORITY")?;
	}
	need(
		r["hia_patch"] == m.hia_patch && r["global_budget"] == m.global_budget,
		"NATIVE_RECEIPT_AGREEMENT",
	)?;
	need(
		m.hia_patch["batch_records"]
			== m.request
				.members
				.iter()
				.map(|m| m.edits.len() as u64)
				.sum::<u64>()
			&& m.hia_patch["ffi_return_word"] == 0,
		"NATIVE_RESULT",
	)?;
	match &m.parent_artifact_id {
		None => {
			need(call["tool"] == "weight_cohort_patch", "PATCH_TOOL")?;
			need(
				call["arguments"]
					== serde_json::to_value(&m.request)
						.map_err(|_| "REQUEST_SERIALIZE".to_owned())?,
				"PATCH_ARGUMENTS",
			)?;
		}
		Some(parent) => {
			need(
				call["tool"] == "weight_cohort_restore"
					&& call["arguments"]["artifact_id"] == *parent
					&& call["arguments"]["request_id"] == m.request.request_id,
				"RESTORE_ARGUMENTS",
			)?;
		}
	}
	Ok(())
}

#[derive(Deserialize)]
struct Pin {
	name: String,
	sha256: String,
	bytes: u64,
}
type Files = BTreeMap<String, Vec<u8>>;
fn read_pins(root: &Path) -> Result<Files> {
	use std::os::unix::fs::MetadataExt;
	let pins: Vec<Pin> = serde_json::from_str(include_str!("../INPUT_PINS.json"))
		.map_err(|_| "INPUT_PINS".to_owned())?;
	need(pins.len() == 12, "PIN_COUNT")?;
	let mut files = Files::new();
	for pin in pins {
		let path = root.join(&pin.name);
		let before = fs::symlink_metadata(&path).map_err(|_| "INPUT_METADATA".to_owned())?;
		need(
			before.is_file()
				&& !before.file_type().is_symlink()
				&& before.nlink() == 1
				&& before.mode() & 0o777 == 0o600
				&& before.len() == pin.bytes
				&& pin.bytes <= 1_048_576,
			"PRIVATE_INPUT_FILE",
		)?;
		let data = fs::read(&path).map_err(|_| "INPUT_READ".to_owned())?;
		let after = fs::symlink_metadata(&path).map_err(|_| "INPUT_METADATA".to_owned())?;
		need(
			before.dev() == after.dev()
				&& before.ino() == after.ino()
				&& before.len() == after.len()
				&& before.mtime() == after.mtime()
				&& before.mtime_nsec() == after.mtime_nsec()
				&& before.ctime() == after.ctime()
				&& before.ctime_nsec() == after.ctime_nsec(),
			"INPUT_CHANGED_DURING_READ",
		)?;
		need(
			data.len() as u64 == pin.bytes && sha(&data) == pin.sha256,
			"PINNED_INPUT_BYTES",
		)?;
		need(files.insert(pin.name, data).is_none(), "DUPLICATE_PIN")?;
	}
	Ok(files)
}
const PATCH_ID: &str = "wc1_fd8db5f636f098cb71b8be6538bd52c9d150ee3abadfd0b969288320818e44aa";
const RESTORE_ID: &str = "wc1_48eca1dd5ade34c6e394ce34390815a14ae0111053e4fd3073ea1d1d88f76801";
fn bytes<'a>(files: &'a Files, name: &str) -> Result<&'a [u8]> {
	files
		.get(name)
		.map(Vec::as_slice)
		.ok_or_else(|| "WHITELISTED_INPUT_MISSING".to_owned())
}
fn manifest(files: &Files, id: &str) -> Result<(Manifest, String)> {
	let raw = bytes(
		files,
		&format!("state/weight-artifacts-v1/{id}/manifest.json"),
	)?;
	let m: Manifest =
		serde_json::from_value(unique_json(raw)?).map_err(|_| "MANIFEST_TYPED".to_owned())?;
	let mut canonical = serde_json::to_value(&m).map_err(|_| "MANIFEST_SERIALIZE".to_owned())?;
	canonical
		.as_object_mut()
		.ok_or_else(|| "MANIFEST_OBJECT".to_owned())?
		.remove("artifact_id");
	let encoded = serde_json::to_vec(&canonical).map_err(|_| "MANIFEST_SERIALIZE".to_owned())?;
	need(
		m.artifact_id == format!("wc1_{}", sha(&encoded)),
		"CANONICAL_MANIFEST_ID",
	)?;
	Ok((m, sha(raw)))
}
fn projection(
	files: &Files,
	id: &str,
	call_name: &str,
	source: &[u8],
	output: &[u8],
) -> Result<VerifiedProjection> {
	let (m, msha) = manifest(files, id)?;
	need(m.artifact_id == id, "EXACT_ARTIFACT_ID")?;
	let actual = bytes(
		files,
		&format!("state/weight-artifacts-v1/{id}/model.safetensors"),
	)?;
	need(actual == output, "FULL_ARTIFACT_READBACK")?;
	let members = descriptors(&m, source, actual)?;
	let prefix = format!("state/weight-cohort-journal-v1/{}", m.request.request_id);
	let intent = unique_json(bytes(files, &format!("{prefix}/intent.json"))?)?;
	let outcome = unique_json(bytes(files, &format!("{prefix}/outcome.json"))?)?;
	verify_journal(&m, &msha, &intent, &outcome)?;
	verify_call(&m, &unique_json(bytes(files, call_name)?)?)?;
	Ok(VerifiedProjection(Projection {
		schema: "hepta.weight.archived-owner-evaluation-subject.v1",
		artifact_id: m.artifact_id,
		request_id: m.request.request_id,
		manifest_sha256: msha,
		source_sha256: m.request.expected_sha256,
		target_sha256: m.target_sha256,
		source_size_bytes: m.source_size_bytes,
		identity: m.request.identity,
		members,
		restoration_of: m.parent_artifact_id,
		restored_source_sha256: m.restored_source_sha256,
		production_eligible: false,
		model_quality_proven: false,
		live_owner_read_cohort_executed: false,
	}))
}
pub struct VerifiedPair {
	patch: VerifiedProjection,
	restore: VerifiedProjection,
}
fn inverse_relation(p: &Projection, r: &Projection) -> Result<()> {
	need(
		p.restoration_of.is_none() && p.restored_source_sha256.is_none(),
		"ORIGINAL_RELATION",
	)?;
	need(
		r.restoration_of.as_ref() == Some(&p.artifact_id)
			&& r.restored_source_sha256.as_ref() == Some(&p.source_sha256),
		"RESTORED_RELATION",
	)?;
	need(
		r.source_sha256 == p.target_sha256 && r.target_sha256 == p.source_sha256,
		"RESTORED_FULL_IDENTITY",
	)?;
	need(r.identity == p.identity, "RESTORED_OWNER_IDENTITIES")?;
	need(r.members.len() == p.members.len(), "RESTORE_MEMBER_COUNT")?;
	for m in &p.members {
		let n = r
			.members
			.iter()
			.find(|n| n.tensor_name == m.tensor_name)
			.ok_or_else(|| "RESTORE_MEMBERS".to_owned())?;
		need(
			m.shape == n.shape
				&& m.dtype == n.dtype
				&& m.data_offsets == n.data_offsets
				&& m.tensor_file_offset == n.tensor_file_offset
				&& m.tensor_byte_length == n.tensor_byte_length
				&& m.source_size_bytes == n.source_size_bytes
				&& m.request_edits.len() == n.request_edits.len(),
			"RESTORE_DESCRIPTOR",
		)?;
		for a in &m.request_edits {
			let b = n
				.request_edits
				.iter()
				.find(|b| b.index == a.index)
				.ok_or_else(|| "RESTORE_EDIT_SET".to_owned())?;
			need(
				a.expected_hex == b.replacement_hex && a.replacement_hex == b.expected_hex,
				"EXACT_INVERSE_WORDS",
			)?;
		}
	}
	Ok(())
}
pub fn verify_pair(root: &Path) -> Result<VerifiedPair> {
	let files = read_pins(root)?;
	let source = bytes(&files, "assets/BP4.safetensors")?;
	let target = bytes(&files, "assets/CANDIDATE_B49.safetensors")?;
	let patch = projection(
		&files,
		PATCH_ID,
		"output/CALL_01.returned.private.json",
		source,
		target,
	)?;
	let restore = projection(
		&files,
		RESTORE_ID,
		"output/CALL_02.returned.private.json",
		target,
		source,
	)?;
	inverse_relation(&patch.0, &restore.0)?;
	Ok(VerifiedPair { patch, restore })
}
impl VerifiedPair {
	pub fn sanitized_summary(&self) -> Value {
		let p = &self.patch.0;
		let r = &self.restore.0;
		json!({
			"schema":"hepta.weight.archived-owner-projection-result.v1","passed":true,
			"implementation":"standalone_rust_readback_verifier","live_read_cohort_executed":false,
			"archive_sha256":"de6adff82033d8f994ef47289491e2a345e4d19f317362b1beef7626bc64bde4",
			"inner_archive_sha256":"2067c7994af801fb845b1f8556b6c42a9649f2cd2c78c92ca2ef5b582bf95fd2",
			"pinned_input_files":12,"verified_native_owner_records":2,
			"members_per_record":p.members.len(),"edited_words_per_record":p.members.iter().map(|m|m.request_edits.len()).sum::<usize>(),
			"source_bytes":p.source_size_bytes,"source_sha256":p.source_sha256,"target_sha256":p.target_sha256,
			"patch_manifest_sha256":p.manifest_sha256,"restore_manifest_sha256":r.manifest_sha256,
			"full_source_target_restore_bytes_verified":true,"complete_request_patch_members_verified":true,
			"complete_descriptor_and_edit_sets_verified":true,"all_five_original_identities_preserved":true,
			"exact_inverse_and_restoration_relation_verified":true,"pinned_journal_links_and_returned_receipts_consistent":true,
			"canonical_native_manifest_ids_recomputed":true,"journal_request_digest_recomputed":false,
			"member_budget_positions_counts_and_radii_bound":true,"member_budget_norms_recomputed":false,
			"owner_dependency_manifest_sha256":p.identity.dependency_manifest_sha256,
			"matches_current_laya_dependency_binding":p.identity.dependency_manifest_sha256=="e9344f8e367da3c4adf66369bb897e364d26ecc0a1b9b6d2adad663feb275a6b",
			"model_calls":0,"new_patch_calls":0,"new_restore_calls":0,"production_writes":0,
			"full_behavior_context_loaded":false,"scope_admitted":false,"quality_admitted":false,
			"production_eligible":false,"runtime_service_entrypoint_integrated":false,
			"budget_scope":"preserved historical owner receipt; no new norm-budget qualification"
		})
	}
	pub fn private_json(&self) -> Result<Vec<u8>> {
		serde_json::to_vec_pretty(&json!({"patch":self.patch.0,"restore":self.restore.0}))
			.map_err(|_| "PRIVATE_SERIALIZE".to_owned())
	}
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
