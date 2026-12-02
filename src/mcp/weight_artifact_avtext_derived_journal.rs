// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable original window and one nonrefundable forward charge per fixed phase.
//! Recovery never creates a replacement parent or candidate observation.

use super::*;

pub(super) fn now_ms() -> Result<u64> {
	u64::try_from(
		std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)?
			.as_millis(),
	)
	.context("original AVText wall clock overflow")
}

pub(super) async fn exists(directory: &Path, name: &str) -> Result<bool> {
	match tokio::fs::symlink_metadata(directory.join(name)).await {
		Ok(_) => Ok(true),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error.into()),
	}
}

pub(super) async fn read(directory: &Path, name: &str, cap: u64) -> Result<Value> {
	let raw = rea_files::read_private_bounded(&directory.join(name), &[directory.to_owned()], cap)
		.await?;
	crate::mcp::rea_evidence::parse_unique_json(&raw)
}

pub(super) async fn write(directory: &Path, name: &str, value: &Value, cap: u64) -> Result<()> {
	let bytes = serde_json::to_vec(value)?;
	ensure!(
		bytes.len() as u64 <= cap && cap <= MAX_MANIFEST_BYTES,
		"closed AVText record cap"
	);
	write_record(directory, name, &bytes).await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Saved {
	pub schema: String,
	pub journal_id: String,
	pub plan_sha256: String,
	pub plan: Plan,
	pub created_unix_ms: u64,
	pub expires_unix_ms: u64,
	pub native_boot_clock: clock::Stamp,
	pub preparation_wall_seconds: f64,
}

impl Saved {
	pub fn new(prepared: &Prepared, created: u64, stamp: clock::Stamp) -> Result<Self> {
		Ok(Self {
			schema: "hepta.avtext-derived.original-attempt.v1".into(),
			journal_id: prepared.plan.id()?,
			plan_sha256: prepared.plan.sha()?,
			plan: prepared.plan.clone(),
			created_unix_ms: created,
			expires_unix_ms: created
				.checked_add(ATTEMPT_SECONDS * 1000)
				.context("AVText window overflow")?,
			native_boot_clock: stamp,
			preparation_wall_seconds: prepared.preparation_wall_seconds,
		})
	}
	pub fn sha(&self) -> Result<String> {
		Ok(digest(&serde_json::to_vec(self)?))
	}
	pub fn seal(&self) -> Result<Value> {
		Ok(
			json!({"schema":"hepta.avtext-derived.original-attempt-seal.v1","journal_id":self.journal_id,
			"plan_sha256":self.plan_sha256,"attempt_sha256":self.sha()?}),
		)
	}
	pub fn validate(
		&self,
		id: &str,
		authority: &Authority,
		roots: &[PathBuf],
		state: &Path,
	) -> Result<()> {
		self.plan.validate(authority, roots, state)?;
		self.native_boot_clock.validate()?;
		ensure!(
			self.schema == "hepta.avtext-derived.original-attempt.v1"
				&& self.journal_id == id
				&& self.plan.id()? == id
				&& self.plan.sha()? == self.plan_sha256
				&& self.plan.admissible
				&& self.created_unix_ms > 0
				&& self.created_unix_ms.checked_add(ATTEMPT_SECONDS * 1000)
					== Some(self.expires_unix_ms)
				&& self.preparation_wall_seconds.is_finite()
				&& self.preparation_wall_seconds >= 0.0,
			"saved AVText attempt, budget or original time identity differs"
		);
		Ok(())
	}
	pub async fn remaining(&self) -> Result<Duration> {
		let remaining = self
			.native_boot_clock
			.remaining_at(&clock::sample().await?, ATTEMPT_SECONDS)?;
		let now = now_ms()?;
		ensure!(
			now >= self.created_unix_ms && now < self.expires_unix_ms,
			"original AVText wall window expired or moved backward; inverse only"
		);
		Ok(remaining.min(Duration::from_millis(self.expires_unix_ms - now)))
	}
}

pub(super) async fn load(
	state: &Path,
	roots: &[PathBuf],
	id: &str,
	authority: &Authority,
) -> Result<(PathBuf, Saved)> {
	ensure!(
		crate::mcp::weight_config::valid_sha256(id),
		"original AVText journal digest required"
	);
	let root = state.join("weight-cohort-journal-v1");
	verify_private_directory(&root).await?;
	let directory = root.join(id);
	verify_private_directory(&directory).await?;
	let saved: Saved =
		serde_json::from_value(read(&directory, "avtext-intent.json", MAX_MANIFEST_BYTES).await?)?;
	saved.validate(id, authority, roots, state)?;
	ensure!(
		read(&directory, "avtext-intent-seal.json", 4096).await? == saved.seal()?,
		"saved AVText clock, plan or function differs from its immutable original seal"
	);
	Ok((directory, saved))
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
	Parent,
	Candidate,
	Restored,
}

impl Phase {
	pub fn name(self) -> &'static str {
		match self {
			Self::Parent => "parent",
			Self::Candidate => "candidate",
			Self::Restored => "restored",
		}
	}
	pub fn function(self, saved: &Saved) -> &model::Function {
		if self == Self::Candidate {
			&saved.plan.candidate
		} else {
			&saved.plan.parent
		}
	}
	fn charge(self, saved: &Saved) -> Result<Value> {
		Ok(
			json!({"schema":"hepta.avtext-derived.phase-charge.v1","journal_id":saved.journal_id,
			"plan_sha256":saved.plan_sha256,"attempt_sha256":saved.sha()?,"phase":self,
			"function":self.function(saved),"reserved_seconds":PHASE_SECONDS,"maximum_forward_calls":1,
			"nonrefundable":true,"partial_replay_allowed":false}),
		)
	}
}

pub(super) async fn charged(directory: &Path, phase: Phase) -> Result<bool> {
	exists(directory, &format!("avtext-{}-charge.json", phase.name())).await
}

pub(super) async fn charge(directory: &Path, saved: &Saved, phase: Phase) -> Result<()> {
	ensure!(
		!charged(directory, phase).await?,
		"AVText phase already charged; no partial replay"
	);
	write(
		directory,
		&format!("avtext-{}-charge.json", phase.name()),
		&phase.charge(saved)?,
		4096,
	)
	.await?;
	execution::test_boundary(&format!("{}-charged", phase.name())).await
}

pub(super) fn output_bytes(observation: &Value) -> Result<Vec<u8>> {
	let text = observation["output_hex"]
		.as_str()
		.context("fixed output hex required")?;
	ensure!(
		text.len() == (72 * 96 + 72 * 256) * 8 && text.is_ascii(),
		"fixed complete output extent"
	);
	text.as_bytes()
		.chunks_exact(16)
		.map(|chunk| weight_tensor::unhex(std::str::from_utf8(chunk)?))
		.collect::<Result<Vec<_>>>()
		.map(|parts| parts.concat())
}

pub(super) fn validate_observation(saved: &Saved, phase: Phase, observed: &Value) -> Result<()> {
	let bytes = output_bytes(observed)?;
	ensure!(
		observed["schema"] == "hepta.avtext.fixed-text-observation.v1"
			&& observed["function"] == serde_json::to_value(phase.function(saved))?
			&& observed["pre_words"] == 72 * 96
			&& observed["embedding_words"] == 72 * 256
			&& observed["output_sha256"] == digest(&bytes)
			&& observed["output_bytes"] == bytes.len()
			&& bytes
				.chunks_exact(4)
				.all(|word| f32::from_le_bytes([word[0], word[1], word[2], word[3]]).is_finite())
			&& observed["wall_seconds"]
				.as_f64()
				.is_some_and(|x| x.is_finite() && x >= 0.0)
			&& observed["counts"]
				== json!({"forward_attempts":1,"forward_completed":1,"linear_products":114,
			"layer_ticks":72,"group_updates":82944,"sequence_presentations":72,"gradient_steps":0,"model_fits":0}),
		"saved AVText full forward differs from its original function or fixed extent"
	);
	Ok(())
}

pub(super) fn validate_result(saved: &Saved, phase: Phase, value: &Value) -> Result<()> {
	ensure!(
		value["schema"] == "hepta.avtext-derived.phase-result.v1"
			&& value["journal_id"] == saved.journal_id
			&& value["plan_sha256"] == saved.plan_sha256
			&& value["attempt_sha256"] == saved.sha()?
			&& value["phase"] == serde_json::to_value(phase)?
			&& value["optimizer_steps"] == 0
			&& value["phase_replay_allowed"] == false
			&& value["wall_seconds"]
				.as_f64()
				.is_some_and(|x| x.is_finite() && x >= 0.0)
			&& value["within_original_deadline"].is_boolean()
			&& value["completed"].is_boolean(),
		"saved AVText phase identity differs"
	);
	if value["completed"] == true {
		validate_observation(saved, phase, &value["observation"])?;
	} else {
		ensure!(
			value["observation"].is_null()
				&& value["error"].as_str().is_some_and(|x| x.len() <= 4096),
			"failed phase requires bounded error and cannot claim an observation"
		);
	}
	ensure!(
		value["error"].is_null() || value["error"].as_str().is_some_and(|x| x.len() <= 4096),
		"bounded phase error"
	);
	if value["within_original_deadline"] == true && value["completed"] == true {
		ensure!(
			value["error"].is_null(),
			"successful phase carries an error"
		);
	}
	Ok(())
}

pub(super) async fn recorded(directory: &Path, saved: &Saved, phase: Phase) -> Result<Value> {
	let name = format!("avtext-{}-result.json", phase.name());
	if !exists(directory, &name).await? {
		return Ok(Value::Null);
	}
	ensure!(
		read(
			directory,
			&format!("avtext-{}-charge.json", phase.name()),
			4096
		)
		.await? == phase.charge(saved)?,
		"phase result lacks its original nonrefundable charge"
	);
	let result = read(directory, &name, PHASE_BYTES).await?;
	validate_result(saved, phase, &result)?;
	Ok(result)
}

pub(super) async fn result(
	directory: &Path,
	saved: &Saved,
	phase: Phase,
	value: &Value,
) -> Result<()> {
	ensure!(
		charged(directory, phase).await?,
		"AVText result without original charge"
	);
	validate_result(saved, phase, value)?;
	write(
		directory,
		&format!("avtext-{}-result.json", phase.name()),
		value,
		PHASE_BYTES,
	)
	.await
}

pub(super) async fn ledger(directory: &Path, saved: &Saved) -> Result<Value> {
	let mut phases = Vec::new();
	let mut reserved = 0usize;
	let mut completed = 0usize;
	let mut uncertain = false;
	for phase in [Phase::Parent, Phase::Candidate, Phase::Restored] {
		let charged = charged(directory, phase).await?;
		if charged {
			ensure!(
				read(
					directory,
					&format!("avtext-{}-charge.json", phase.name()),
					4096
				)
				.await? == phase.charge(saved)?,
				"original AVText phase charge changed"
			);
			reserved += 1;
		}
		let value = recorded(directory, saved, phase).await?;
		let done = value["completed"] == true;
		completed += usize::from(done);
		uncertain |= charged && !done;
		phases.push(json!({"phase":phase,"charged":charged,"complete_forward_observed":done,
			"within_original_deadline":value["within_original_deadline"],"partial_work_unknown":charged && !done,
			"result_path":if value.is_null() {Value::Null} else {json!(directory.join(format!("avtext-{}-result.json",phase.name())))},
			"result_sha256":if value.is_null() {Value::Null} else {json!(digest(&serde_json::to_vec(&value)?))},
			"output_sha256":value["observation"]["output_sha256"],"error":value["error"]}));
	}
	Ok(
		json!({"schema":"hepta.avtext-derived.cost-ledger.v1","phases":phases,"reserved_phase_count":reserved,
		"reserved_forward_cap":reserved,"completed_forward_calls_with_durable_results":completed,
		"unobserved_partial_work_possible":uncertain,"maximum_forward_calls":3,
		"optimizer_steps":0,"phase_refunds":false,"charged_phase_replayed":false,
		"original_roundtrip_preparation_wall_seconds":saved.preparation_wall_seconds,
		"standalone_prepare_cost_included_here":false}),
	)
}
