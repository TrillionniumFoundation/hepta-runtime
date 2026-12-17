// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Private retained-science join for the explicit two-coordinate profile.
//! This validates original file identities and recomputes the fixed full64 gates.
//! It does not run an Actor/DP or mint a fresh Runtime process observation.
use super::profile::{File, Profile};
use super::two_coordinate_rational::{self as exact, Distribution, Rat};
use super::{artifact, two_coordinate, two_coordinate_native};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::{Duration, Instant};

const STATUS: &str = "COMPLETE_TWO_COORDINATE_ORIGINAL_ACTOR_ENDPOINT";
const MAX_TOTAL: usize = 16 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authority {
	pub schema: String,
	pub arm: String,
	/// Original H carrier, retained by the administrator who installs the private
	/// profile. Its full bytes remain an external authentication obligation.
	pub original_outer_terminal: File,
	pub original_job_id: String,
	pub original_request_digest: String,
	pub operator_publication_commit: String,
	pub source_manifest: File,
	pub source_files: BTreeMap<String, File>,
	pub owner: File,
	pub complete: File,
	pub manifest: File,
	pub result: File,
	pub proof: File,
	pub baseline: File,
	pub distributions: File,
	pub margin: File,
	pub numeric_before: File,
	pub numeric_after: File,
	pub point: File,
	pub checkpoint_admission: File,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Quality {
	pub schema: String,
	pub authority: artifact::Pin,
	pub result: artifact::Pin,
	pub original_outer_terminal: artifact::Pin,
	pub original_job_id: String,
	pub original_request_digest: String,
	pub original_a5: BTreeMap<String, bool>,
	pub stronger: BTreeMap<String, bool>,
	pub accepted: bool,
	pub roots: usize,
	pub complete_stoploss_distributions: usize,
	pub complete_stoploss_knots: usize,
	pub native_full64_arithmetic: bool,
	pub new_actor_or_dp_calls: u64,
	pub fresh_native_scientific_observation: bool,
	pub original_terminal_fields_validated: bool,
	pub original_request_digest_bound_to_start: bool,
	pub original_stdout_joins_receipt: bool,
	pub original_carrier_authenticated_by_runtime: bool,
	pub quality_scope: String,
}

fn value_pin(value: &Value, expected: &artifact::Pin) -> Result<()> {
	let actual: artifact::Pin = serde_json::from_value(value.clone())?;
	if actual != *expected {
		bail!("complete retained original file pin differs");
	}
	Ok(())
}
fn map<'a>(v: &'a Value, at: &str) -> Result<&'a serde_json::Map<String, Value>> {
	v.as_object()
		.with_context(|| format!("complete object required: {at}"))
}
fn roots() -> Vec<String> {
	let mut out = Vec::with_capacity(64);
	for group in ["iid", "ood"] {
		for world in 0..16 {
			for law in ["learned", "independent"] {
				out.push(format!("{group}_{world:02}/{law}"));
			}
		}
	}
	out
}
fn groups() -> [&'static str; 4] {
	[
		"iid/learned",
		"iid/independent",
		"ood/learned",
		"ood/independent",
	]
}
fn exact_keys(v: &Value, wanted: &[String]) -> Result<()> {
	let m = map(v, "closed full domain")?;
	if m.len() != wanted.len() || wanted.iter().any(|k| !m.contains_key(k)) {
		bail!("incomplete, extra or crossed world/law domain");
	}
	Ok(())
}
fn bool_value(v: &Value) -> Result<bool> {
	v.as_bool().context("explicit typed boolean required")
}
fn eq_flags(v: &Value, computed: &BTreeMap<String, bool>) -> Result<()> {
	let m = map(v, "complete gate map")?;
	if m.len() != computed.len() {
		bail!("missing or extra gate");
	}
	for (k, expected) in computed {
		if bool_value(m.get(k).context("missing named original gate")?)? != *expected {
			bail!("retained gate outcome differs at {k}");
		}
	}
	Ok(())
}
fn rational_roots(v: &Value) -> Result<BTreeMap<String, Rat>> {
	exact_keys(v, &roots())?;
	roots()
		.into_iter()
		.map(|k| Ok((k.clone(), Rat::value(&v[&k])?)))
		.collect()
}
fn group_distribution(v: &Value, group: &str) -> Result<Vec<Distribution>> {
	let rows = v[group]
		.as_array()
		.context("sixteen original root laws required")?;
	if rows.len() != 16 {
		bail!("complete group world count differs");
	}
	rows.iter().map(exact::distribution).collect()
}
fn checkpoint(v: &Value, pair: &artifact::Pair) -> Result<()> {
	value_pin(&v["gzip"], &pair.candidate.pins.artifact)?;
	value_pin(&v["canonical"], &pair.candidate.pins.canonical)?;
	if v["changed_parameter_words"].as_u64() != Some(2)
		|| v["unchanged_network_parameter_words"].as_u64() != Some(4322)
		|| v["allowed_W2_indices"] != json!([[2, 15]])
		|| v["allowed_b2_indices"] != json!([2])
		|| v["all_full_model_content_outside_these_two_slots_unchanged"].as_bool() != Some(true)
		|| v["Belief_W2_row_3_and_bias_3_unchanged"].as_bool() != Some(true)
		|| v["W1_b1_core_confusion_coordinates_all_metadata_unchanged"].as_bool() != Some(true)
	{
		bail!("whole-model two-slot original identity differs");
	}
	Ok(())
}
fn source_name(name: &str) -> Result<()> {
	if name.is_empty()
		|| name.len() > 160
		|| name.contains('\\')
		|| name.starts_with('/')
		|| name
			.split('/')
			.any(|p| p.is_empty() || p == "." || p == "..")
	{
		bail!("safe bounded original member name required");
	}
	Ok(())
}

impl Authority {
	fn files(&self) -> Vec<(&str, &File, usize)> {
		vec![
			("outer_terminal", &self.original_outer_terminal, 1048576),
			("source_manifest", &self.source_manifest, 65536),
			("owner", &self.owner, 65536),
			("complete", &self.complete, 65536),
			("manifest", &self.manifest, 2 * 1048576),
			("result", &self.result, 2 * 1048576),
			("proof", &self.proof, 262144),
			("baseline", &self.baseline, 2 * 1048576),
			("distributions", &self.distributions, 2 * 1048576),
			("margin", &self.margin, 2 * 1048576),
			("numeric_before", &self.numeric_before, 65536),
			("numeric_after", &self.numeric_after, 65536),
			("point", &self.point, 65536),
			("checkpoint_admission", &self.checkpoint_admission, 65536),
		]
	}
}
pub(super) async fn prepare(
	authority: &Authority,
	authority_pin: &artifact::Pin,
	pair: &artifact::Pair,
	profile: &Profile,
) -> Result<Quality> {
	let start = Instant::now();
	let deadline = || -> Result<()> {
		if start.elapsed() > Duration::from_secs(30) {
			bail!("bounded retained full64 validation exceeded");
		}
		Ok(())
	};
	if authority.schema != "wsp-two-coordinate-retained-full64-authority.v1"
		|| !matches!(authority.arm.as_str(), "direct" | "gradient")
		|| authority.original_job_id.is_empty()
		|| authority.original_job_id.len() > 128
		|| authority.operator_publication_commit.len() != 40
		|| !authority
			.operator_publication_commit
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
		bail!("explicit complete private retained-science authority required");
	}
	artifact::digest(&authority.original_request_digest)?;
	let mut raw = BTreeMap::<&str, Vec<u8>>::new();
	let mut total = 0usize;
	let mut paths = BTreeSet::new();
	for (role, file, cap) in authority.files() {
		if !paths.insert(file.path.clone()) {
			bail!("one original cannot impersonate two evidence roles");
		}
		let bytes = two_coordinate::read_private(file, cap, profile).await?;
		total = total
			.checked_add(bytes.len())
			.context("bounded custody total")?;
		if total > MAX_TOTAL {
			bail!("retained quality input total cap");
		}
		raw.insert(role, bytes);
	}
	// Check original MCP text identity, successful durable terminal and full logs.
	// Its authenticated origin still comes from the admitted private installer,
	// not from an alleged signature or a new Runtime scientific observation.
	let terminal = crate::mcp::rea_evidence::parse_unique_json(&raw["outer_terminal"])?;
	let terminal_stdout = two_coordinate_native::original_terminal(
		&terminal,
		&authority.original_job_id,
		&authority.original_request_digest,
	)?;
	let parse = |key: &str| crate::mcp::rea_evidence::parse_unique_json(&raw[key]);
	let source = parse("source_manifest")?;
	if source["schema"] != "q-two-coordinate-original-Actor-source-manifest-v1"
		|| source["files_count"].as_u64() != Some(authority.source_files.len() as u64)
		|| authority.source_files.is_empty()
		|| authority.source_files.len() > 40
		|| map(&source["files"], "source closure")?.len() != authority.source_files.len()
	{
		bail!("complete original endpoint source closure differs");
	}
	let mut sources = BTreeMap::<String, Vec<u8>>::new();
	for (name, file) in &authority.source_files {
		source_name(name)?;
		if !paths.insert(file.path.clone()) {
			bail!("duplicate source authority path");
		}
		value_pin(&source["files"][name], &file.pin)?;
		let bytes = two_coordinate::read_private(file, 1048576, profile).await?;
		total = total
			.checked_add(bytes.len())
			.context("bounded source total")?;
		if total > MAX_TOTAL {
			bail!("whole retained source/quality input cap");
		}
		sources.insert(name.clone(), bytes);
	}
	for (name, sha) in [
		(
			"endpoint_worker.py",
			"397dbd509ed4012476284590fe72f80f3872abbec1316b66b9dc9ae3676c1b9b",
		),
		(
			"endpoint_owner.py",
			"4ccc765be1a45d1ccf8057dc052a538c845f7a5ce09ef8ba89638c9729c5afd0",
		),
		(
			"endpoint_guard.py",
			"c91d01a92a33123e1526d2fd49eda16dc93fe283b94cd2df35a60f2ccdbc298b",
		),
		(
			"two_coordinate_contract.py",
			"9999b414e874cc33dbb9e459ac62b81fc7a887cd78fb0bf7f57709dceaba0f85",
		),
	] {
		if artifact::sha(
			sources
				.get(name)
				.context("complete fixed source member required")?,
		) != sha
		{
			bail!("qualified original full64 source member differs");
		}
	}
	let request = crate::mcp::rea_evidence::parse_unique_json(
		sources
			.get("ENDPOINT_REQUEST.json")
			.context("original endpoint request")?,
	)?;
	let binding = crate::mcp::rea_evidence::parse_unique_json(
		sources
			.get("UPSTREAM_BINDING.json")
			.context("original unchanged source/runtime binding")?,
	)?;
	let actor_pins = map(
		&binding["original_actor_source_pins"],
		"original Actor source closure",
	)?;
	if actor_pins.is_empty()
		|| actor_pins.len() > 16
		|| artifact::sha(&serde_json::to_vec(&binding["original_actor_source_pins"])?)
			!= profile.feature_pipeline_sha256
	{
		bail!("registered feature pipeline does not bind original Actor source closure");
	}
	let owner = parse("owner")?;
	let complete = parse("complete")?;
	let manifest = parse("manifest")?;
	let result = parse("result")?;
	let proof = parse("proof")?;
	let baseline = parse("baseline")?;
	let margin = parse("margin")?;
	let point = parse("point")?;
	let admission = parse("checkpoint_admission")?;
	if owner["schema"] != "two-coordinate-original-Actor-owner-result-v1"
		|| owner["status"] != "CHILD_SUCCEEDED"
		|| !owner["error"].is_null()
		|| owner["child"]["child_returncode"].as_i64() != Some(0)
		|| owner["child"]["child_started"].as_bool() != Some(true)
		|| owner["child"]["direct_child_reaped"].as_bool() != Some(true)
		|| owner["child"]["all_descendants_reaped"].as_bool() != Some(true)
		|| owner["child"]["kernel_no_children"].as_bool() != Some(true)
		|| !owner["child"]["error"].is_null()
		|| owner["automatic_retry"].as_bool() != Some(false)
		|| owner["production_adoption"].as_bool() != Some(false)
		|| owner["custody"]["whole_file_hashes_verified"].as_bool() != Some(true)
	{
		bail!("actual owner is incomplete, failed, pending or not completely reaped");
	}
	if terminal_stdout["status"] != owner["status"]
		|| terminal_stdout["receipt"] != owner["receipt"]
		|| terminal_stdout["quality"] != owner["quality"]
		|| terminal_stdout.get("error") != Some(&Value::Null)
	{
		bail!("whole original terminal stdout does not join the complete owner receipt");
	}
	value_pin(&owner["source_manifest"], &authority.source_manifest.pin)?;
	for (role, pin) in [
		("complete", &authority.complete.pin),
		("results", &authority.result.pin),
		("manifest", &authority.manifest.pin),
	] {
		value_pin(&owner["receipt"][role], pin)?;
	}
	value_pin(&complete["results"], &authority.result.pin)?;
	value_pin(&complete["manifest"], &authority.manifest.pin)?;
	let files = map(&manifest["files"], "entire original evidence manifest")?;
	if files.is_empty() || files.len() > 1024 {
		bail!("bounded original manifest");
	}
	let mut stored = 0u64;
	for (name, value) in files {
		source_name(name)?;
		let pin: artifact::Pin = serde_json::from_value(value.clone())?;
		artifact::digest(&pin.sha256)?;
		if pin.bytes > 32 * 1048576 {
			bail!("original per-file bound differs");
		}
		stored = stored
			.checked_add(pin.bytes)
			.context("bounded original output sum")?;
	}
	if stored > 512 * 1048576
		|| manifest["stored_bytes"].as_u64() != Some(stored)
		|| owner["custody"]["registered_files_checked"].as_u64() != Some(files.len() as u64)
		|| owner["custody"]["registered_bytes_checked"].as_u64() != Some(stored)
	{
		bail!("whole original output custody count differs");
	}
	for (name, file) in [
		("RESULTS.json", &authority.result),
		("private/ENDPOINT_PROOF.json", &authority.proof),
		("private/BASELINE_AUTHORITY.json", &authority.baseline),
		(
			"private/ROOT_RISK_DISTRIBUTIONS.json.gz",
			&authority.distributions,
		),
		("private/ORIGINAL_MARGIN_RESULT.json", &authority.margin),
		("NUMERIC_PROFILE_BEFORE.json", &authority.numeric_before),
		("NUMERIC_PROFILE_AFTER.json", &authority.numeric_after),
		("private/TWO_COORDINATE_POINT.json", &authority.point),
		(
			"private/WHOLE_CHECKPOINT_ADMISSION.json",
			&authority.checkpoint_admission,
		),
	] {
		value_pin(&manifest["files"][name], &file.pin)?;
	}
	value_pin(
		&manifest["files"]["private/candidate_00.json.gz"],
		&pair.candidate.pins.artifact,
	)?;
	value_pin(
		&manifest["files"]["private/ORIGINAL_MARGIN_PARENT.json.gz"],
		&pair.parent.pins.artifact,
	)?;
	let request_pin = artifact::Pin::of(
		sources
			.get("ENDPOINT_REQUEST.json")
			.context("original request")?,
	);
	value_pin(&manifest["files"]["REQUEST.original.json"], &request_pin)?;
	if result["schema"] != "two-coordinate-original-Actor-endpoint-result-v1"
		|| result["status"] != STATUS
		|| complete["status"] != STATUS
		|| result["preparation_arm"] != authority.arm
		|| request["arm"] != authority.arm
		|| result["counts"] != complete["counts"]
		|| result["counts"] != owner["receipt"]["counts"]
		|| result["value_DP_passes"].as_u64() != Some(64)
		|| result["legacy_risk_passes"].as_u64() != Some(64)
		|| result["physical_new_candidates"].as_u64() != Some(1)
		|| result["numeric_profile_before_after_equal"].as_bool() != Some(true)
		|| result["production_adoption"].as_bool() != Some(false)
		|| result["current_Fresh32_used"].as_bool() != Some(false)
		|| result["fresh_holdout"].as_bool() != Some(false)
		|| result["actual_F64_global_optimality"].as_bool() != Some(false)
	{
		bail!("incomplete or differently scoped original endpoint");
	}
	for (key, expected) in [
		("worlds_read", 32),
		("state_rows_read", 15066),
		("actual_predict_started", 45198),
		("actual_predict_returned", 45198),
		("current_AXIS1_word_gate_rows", 15066),
		("candidate_value_passes", 64),
		("candidate_value_updates", 30132),
		("risk_distribution_passes", 64),
		("risk_evaluator_calls_started", 64),
		("risk_evaluator_calls_returned", 64),
		("risk_state_updates_completed", 30132),
		("stoploss_distribution_checks", 64),
		("native_calls", 0),
		("new_worlds", 0),
		("solver_calls", 0),
		("training_calls", 0),
	] {
		if result["counts"][key].as_u64() != Some(expected) {
			bail!("actual full work counter differs at {key}");
		}
	}
	value_pin(&result["source_seal"], &authority.source_manifest.pin)?;
	value_pin(&result["request"], &request_pin)?;
	value_pin(&result["candidate_point"], &authority.point.pin)?;
	value_pin(
		&result["whole_checkpoint_admission"],
		&authority.checkpoint_admission.pin,
	)?;
	if result["original_source_seal"] != binding["upstream_source_seal"] {
		bail!("original source closure differs");
	}
	checkpoint(&result["checkpoint"], pair)?;
	if result["checkpoint"]["canonical"] != point["candidate_canonical"]
		|| point["parent_canonical"] != serde_json::to_value(&pair.parent.pins.canonical)?
		|| point["arm"] != authority.arm
		|| admission["changed_parameter_words"].as_u64() != Some(2)
	{
		bail!("original prepared point belongs to another pair");
	}
	if proof["schema"] != "two-coordinate-complete-original-Actor-endpoint-v1"
		|| proof["checkpoint"] != result["checkpoint"]
		|| proof["source_seal"] != result["source_seal"]
		|| proof["request"] != result["request"]
		|| proof["upstream_source_seal"] != result["original_source_seal"]
		|| proof["expected_actual_predict"].as_u64() != Some(45198)
		|| proof["expected_value_passes"].as_u64() != Some(64)
		|| proof["expected_risk_passes"].as_u64() != Some(64)
		|| proof["original_X_actual_word_gate_complete"].as_bool() != Some(true)
		|| proof["actual_policy_overrides_reference_at_every_fork"].as_bool() != Some(true)
	{
		bail!("complete original execution proof differs");
	}
	let members = proof["members"]
		.as_array()
		.context("complete original execution members")?;
	let mut member_names = BTreeSet::new();
	for row in members {
		let name = row["path"].as_str().context("original member path")?;
		source_name(name)?;
		if !member_names.insert(name.to_owned())
			|| !files.contains_key(name)
			|| row["pin"] != manifest["files"][name]
		{
			bail!("original proof membership differs");
		}
	}
	for root in roots() {
		let name = format!("private/{root}/candidate_0_VALUES_RISK.json.gz");
		if !member_names.contains(&name) {
			bail!("one of64 complete value/risk originals is missing");
		}
	}
	if raw["numeric_before"] != raw["numeric_after"]
		|| artifact::sha(&raw["numeric_before"]) != profile.numerical_profile_sha256
	{
		bail!("original numerical profile changed or registration differs");
	}
	value_pin(&proof["numeric_profile"], &authority.numeric_after.pin)?;
	if margin["status"] != "COMPLETE_SAME_CELL_MARGIN_ACTUAL_ENDPOINT"
		|| margin["passes_original_five_gates_and_strict_X_and_X_risk"].as_bool() != Some(true)
		|| margin["checkpoint"]["canonical"] != serde_json::to_value(&pair.parent.pins.canonical)?
	{
		bail!("whole incumbent MARGIN authority differs");
	}
	// One bounded gzip stream containing all four groups; no model decompression
	// or risk re-evaluation is performed here.
	let mut expanded = Vec::new();
	let mut decoder = flate2::bufread::GzDecoder::new(raw["distributions"].as_slice());
	decoder
		.by_ref()
		.take((2 * 1048576 + 1) as u64)
		.read_to_end(&mut expanded)?;
	if expanded.len() > 2 * 1048576 || !decoder.into_inner().is_empty() {
		bail!("one complete bounded original risk gzip required");
	}
	let distributions = crate::mcp::rea_evidence::parse_unique_json(&expanded)?;
	let keys: Vec<String> = groups().iter().map(|g| (*g).to_owned()).collect();
	exact_keys(&distributions, &keys)?;
	for name in ["A", "X"] {
		exact_keys(&baseline["root_distributions"][name], &keys)?;
	}
	let actual = rational_roots(&result["root_values_exact"])?;
	let a = rational_roots(&baseline["A_roots"])?;
	let x = rational_roots(&baseline["X_roots"])?;
	exact_keys(&margin["all64_root_comparison"], &roots())?;
	exact_keys(&result["all64_root_comparison"], &roots())?;
	exact_keys(
		&result["stronger_frozen_two_coordinate_gates"]["complete_stoploss_checks"],
		&roots(),
	)?;
	let zero = Rat::integer(0);
	let (mut sum_a, mut sum_x, mut sum_margin) = (zero.clone(), zero.clone(), zero.clone());
	let mut sums = BTreeMap::new();
	let mut deltas = BTreeMap::new();
	for root in roots() {
		deadline()?;
		let delta = actual[&root].sub(&x[&root])?;
		deltas.insert(root.clone(), delta.clone());
		let da = actual[&root].sub(&a[&root])?;
		let dm = actual[&root].sub(&Rat::value(
			&margin["all64_root_comparison"][&root]["actual"],
		)?)?;
		sum_a = sum_a.add(&da)?;
		sum_x = sum_x.add(&delta)?;
		sum_margin = sum_margin.add(&dm)?;
		let (world, law) = root.split_once('/').context("fixed root")?;
		let group = format!(
			"{}/{}",
			world.split('_').next().context("fixed group")?,
			law
		);
		let prior = sums.remove(&group).unwrap_or_else(|| zero.clone());
		sums.insert(group, prior.add(&da)?);
		let row = &result["all64_root_comparison"][&root];
		if Rat::value(&row["actual"])? != actual[&root]
			|| Rat::value(&row["A"])? != a[&root]
			|| Rat::value(&row["AXIS1"])? != x[&root]
			|| Rat::value(&row["delta_A"])? != da
			|| Rat::value(&row["delta_AXIS1"])? != delta
		{
			bail!("complete root table/provenance comparison differs");
		}
		if Rat::value(&result["stronger_frozen_two_coordinate_gates"]["root_deltas_vs_X"][&root])?
			!= delta
		{
			bail!("original per-root stronger delta differs");
		}
	}
	let mut cvar = BTreeMap::new();
	let mut es0 = BTreeMap::new();
	let mut stoploss_ok = true;
	let mut knots_count = 0usize;
	for group in groups() {
		deadline()?;
		let new = group_distribution(&distributions, group)?;
		let old_a = group_distribution(&baseline["root_distributions"]["A"], group)?;
		let old_x = group_distribution(&baseline["root_distributions"]["X"], group)?;
		let (nc, ne) = exact::metrics(&exact::mixture(&new)?)?;
		let (ac, ae) = exact::metrics(&exact::mixture(&old_a)?)?;
		let (xc, xe) = exact::metrics(&exact::mixture(&old_x)?)?;
		for (record, cv, es) in [
			(&result["root_mixture_risk_metrics"][group], &nc, &ne),
			(&baseline["A_risk"][group], &ac, &ae),
			(&baseline["X_risk"][group], &xc, &xe),
		] {
			if Rat::value(&record["lower_CVaR_5_percent"])? != *cv
				|| Rat::value(&record["expected_shortfall_at_zero"])? != *es
			{
				bail!("original mixture-before-quantile risk definition differs");
			}
		}
		cvar.insert(group.to_owned(), nc.sub(&ac)?);
		es0.insert(group.to_owned(), ne.sub(&ae)?);
		let (g, law) = group.split_once('/').context("fixed group/law")?;
		for world in 0..16 {
			deadline()?;
			let root = format!("{g}_{world:02}/{law}");
			let knots = exact::all_stoploss(&new[world], &old_x[world])?;
			knots_count = knots_count
				.checked_add(knots.len())
				.context("bounded exact knots")?;
			if knots_count > 186624 {
				bail!("complete all64 knot cap exceeded");
			}
			let safe = knots.iter().all(|(_, delta)| *delta <= zero);
			stoploss_ok &= safe;
			let record =
				&result["stronger_frozen_two_coordinate_gates"]["complete_stoploss_checks"][&root];
			if bool_value(&record["safe"])? != safe
				|| record["new_atoms"].as_u64() != Some(new[world].len() as u64)
				|| record["old_atoms"].as_u64() != Some(old_x[world].len() as u64)
			{
				bail!("retained complete stoploss outcome differs");
			}
			let recorded = record["knots"]
				.as_array()
				.context("complete exact knot ledger")?;
			if recorded.len() > 2917 {
				bail!("bounded original knot ledger");
			}
			let mut seen = BTreeMap::new();
			for row in recorded {
				let knot = Rat::value(&row["knot"])?;
				let delta = Rat::value(&row["new_minus_old"])?;
				if seen.insert(knot, delta).is_some() {
					bail!("duplicate exact risk knot");
				}
			}
			let computed: BTreeMap<_, _> = knots.iter().cloned().collect();
			for (knot, delta) in &knots {
				if seen.get(knot) != Some(delta) {
					bail!("original risk ledger omits or changes a support knot");
				}
			}
			// The original ledger may also include zero. Such extras must be true,
			// and cannot substitute for any knot from either full support.
			for (knot, delta) in seen {
				if !computed.contains_key(&knot)
					&& exact::stoploss(&new[world], &knot)?
						.sub(&exact::stoploss(&old_x[world], &knot)?)?
						!= delta
				{
					bail!("extra recorded exact risk knot differs");
				}
			}
		}
	}
	let flags = map(
		&result["truthful_endpoint_evidence"],
		"complete typed original execution flags",
	)?;
	let required = [
		"whole_source_and_profile_bound",
		"parent_word_identity",
		"one_REPAIR_W2_word_and_REPAIR_bias_only",
		"complete_actual_forward",
		"baseline_full_score_word_gate",
		"whole_graph_contract",
		"actual_value_and_legacy_risk_complete",
		"risk_mean_correction_identity",
	];
	if flags.len() != required.len() || required.iter().any(|k| !flags.contains_key(*k)) {
		bail!("complete original execution evidence required");
	}
	let mut evidence = true;
	for key in required {
		evidence &= bool_value(&flags[key])?;
	}
	let original_a5 = BTreeMap::from([
		("evidence_complete".into(), evidence),
		("strict_primary_mean_gain".into(), sum_a > zero),
		(
			"four_group_primary_mean_non_drop".into(),
			sums.values().all(|v| *v >= zero),
		),
		(
			"four_group_legacy_CVaR_non_drop".into(),
			cvar.values().all(|v| *v >= zero),
		),
		(
			"four_group_legacy_shortfall_non_increase".into(),
			es0.values().all(|v| *v <= zero),
		),
	]);
	let positive = |prefix: &str, limit: usize| {
		(0..limit).any(|i| {
			["learned", "independent"]
				.iter()
				.all(|law| deltas[&format!("{prefix}_{i:02}/{law}")] > zero)
		})
	};
	let stronger = BTreeMap::from([
		(
			"per_root_J_non_drop_vs_X".into(),
			deltas.values().all(|v| *v >= zero),
		),
		(
			"every_world_law_complete_stoploss_nonincrease_vs_X".into(),
			stoploss_ok,
		),
		(
			"both_laws_strict_positive_in_an_IID_world".into(),
			positive("iid", 16),
		),
		(
			"both_laws_strict_positive_in_a_non_ood15_OOD_world".into(),
			positive("ood", 15),
		),
		(
			"full64_mean_J_strictly_above_MARGIN".into(),
			sum_margin > zero,
		),
	]);
	eq_flags(
		&result["numerical_gates_original_A5"]["gates"],
		&original_a5,
	)?;
	eq_flags(
		&result["stronger_frozen_two_coordinate_gates"]["gates"],
		&stronger,
	)?;
	if Rat::value(&result["numerical_gates_original_A5"]["delta_J_exact"])? != sum_a.div_int(64)?
		|| Rat::value(&result["stronger_frozen_two_coordinate_gates"]["J_delta_all64_vs_X"])?
			!= sum_x.div_int(64)?
		|| Rat::value(&result["stronger_frozen_two_coordinate_gates"]["J_delta_all64_vs_MARGIN"])?
			!= sum_margin.div_int(64)?
	{
		bail!("complete exact aggregate objectives differ");
	}
	let accepted = original_a5.values().all(|b| *b) && stronger.values().all(|b| *b);
	if bool_value(&result["passes_all_original_and_frozen_stronger_gates"])? != accepted
		|| bool_value(&owner["quality"]["passes_all_original_and_frozen_stronger_gates"])?
			!= accepted
	{
		bail!("original completed execution was misreported as quality acceptance");
	}
	deadline()?;
	Ok(Quality {
		schema: "wsp-two-coordinate-retained-full64-recheck.v1".into(),
		authority: authority_pin.clone(),
		result: authority.result.pin.clone(),
		original_outer_terminal: authority.original_outer_terminal.pin.clone(),
		original_job_id: authority.original_job_id.clone(),
		original_request_digest: authority.original_request_digest.clone(),
		original_a5,
		stronger,
		accepted,
		roots: 64,
		complete_stoploss_distributions: 64,
		complete_stoploss_knots: knots_count,
		native_full64_arithmetic: false,
		new_actor_or_dp_calls: 0,
		fresh_native_scientific_observation: false,
		original_terminal_fields_validated: true,
		original_request_digest_bound_to_start: true,
		original_stdout_joins_receipt: true,
		original_carrier_authenticated_by_runtime: false,
		quality_scope:
			"32 retained development worlds; two frozen laws each; no Fresh or live adoption".into(),
	})
}
