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
	.context("original AVText head wall clock overflow")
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
		"closed AVText head record cap"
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
			schema: "hepta.avtext-head.original-attempt.v1".into(),
			journal_id: prepared.plan.id()?,
			plan_sha256: prepared.plan.sha()?,
			plan: prepared.plan.clone(),
			created_unix_ms: created,
			expires_unix_ms: created
				.checked_add(ATTEMPT_SECONDS * 1000)
				.context("AVText head window overflow")?,
			native_boot_clock: stamp,
			preparation_wall_seconds: prepared.preparation_wall_seconds,
		})
	}
	pub fn sha(&self) -> Result<String> {
		Ok(digest(&serde_json::to_vec(self)?))
	}
	pub fn seal(&self) -> Result<Value> {
		Ok(
			json!({"schema":"hepta.avtext-head.original-attempt-seal.v1","journal_id":self.journal_id,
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
			self.schema == "hepta.avtext-head.original-attempt.v1"
				&& self.journal_id == id
				&& self.plan.id()? == id
				&& self.plan.sha()? == self.plan_sha256
				&& self.plan.admissible
				&& self.created_unix_ms > 0
				&& self.created_unix_ms.checked_add(ATTEMPT_SECONDS * 1000)
					== Some(self.expires_unix_ms)
				&& self.preparation_wall_seconds.is_finite()
				&& self.preparation_wall_seconds >= 0.0,
			"saved AVText head attempt, budget or original time identity differs"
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
			"original AVText head wall window expired or moved backward; inverse only"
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
		"original AVText head journal digest required"
	);
	let root = state.join("weight-cohort-journal-v1");
	verify_private_directory(&root).await?;
	let directory = root.join(id);
	verify_private_directory(&directory).await?;
	let saved: Saved =
		serde_json::from_value(read(&directory, "avhead-intent.json", MAX_MANIFEST_BYTES).await?)?;
	saved.validate(id, authority, roots, state)?;
	ensure!(
		read(&directory, "avhead-intent-seal.json", 4096).await? == saved.seal()?,
		"saved AVText head clock, plan or function differs from its immutable original seal"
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
			json!({"schema":"hepta.avtext-head.phase-charge.v1","journal_id":saved.journal_id,
			"plan_sha256":saved.plan_sha256,"attempt_sha256":saved.sha()?,"phase":self,
			"function":self.function(saved),"reserved_seconds":PHASE_SECONDS,"maximum_forward_calls":1,
			"nonrefundable":true,"partial_replay_allowed":false}),
		)
	}
}

pub(super) async fn charged(directory: &Path, phase: Phase) -> Result<bool> {
	exists(directory, &format!("avhead-{}-charge.json", phase.name())).await
}

pub(super) async fn charge(directory: &Path, saved: &Saved, phase: Phase) -> Result<()> {
	ensure!(
		!charged(directory, phase).await?,
		"AVText head phase already charged; no partial replay"
	);
	write(
		directory,
		&format!("avhead-{}-charge.json", phase.name()),
		&phase.charge(saved)?,
		4096,
	)
	.await?;
	execution::test_boundary(&format!("{}-charged", phase.name())).await
}

pub(super) fn score_name(phase: Phase) -> String {
	format!("avhead-{}-scores.bin", phase.name())
}

fn binary_extent(name: &str) -> Result<usize> {
	match name {
		"avhead-packet.bin" => Ok(kernel::profile::PACKET_BYTES),
		"avhead-parent-scores.bin"
		| "avhead-candidate-scores.bin"
		| "avhead-restored-scores.bin" => Ok(kernel::profile::SCORE_BYTES),
		_ => anyhow::bail!("closed head binary journal name required"),
	}
}

fn admitted_name(name: &str) -> bool {
	let name = name.strip_prefix(".pending-").unwrap_or(name);
	matches!(
		name,
		"avhead-intent.json"
			| "avhead-intent-seal.json"
			| "avhead-observed-quality.json"
			| "avhead-result.json"
			| "avhead-recovery.json"
			| "avhead-packet.bin"
			| "avhead-parent-charge.json"
			| "avhead-candidate-charge.json"
			| "avhead-restored-charge.json"
			| "avhead-parent-result.json"
			| "avhead-candidate-result.json"
			| "avhead-restored-result.json"
			| "avhead-parent-scores.bin"
			| "avhead-candidate-scores.bin"
			| "avhead-restored-scores.bin"
	)
}

async fn binary_quota(directory: &Path, incoming: usize) -> Result<()> {
	let mut entries = tokio::fs::read_dir(directory).await?;
	let mut bytes = incoming as u64;
	let mut count = 0usize;
	while let Some(entry) = entries.next_entry().await? {
		let name = entry.file_name();
		let name = name.to_str().context("head journal UTF-8 name")?;
		ensure!(admitted_name(name), "foreign entry in fixed head journal");
		let metadata = tokio::fs::symlink_metadata(entry.path()).await?;
		ensure!(
			metadata.is_file() && !metadata.file_type().is_symlink(),
			"head journal regular files only"
		);
		#[cfg(unix)]
		{
			use std::os::unix::fs::MetadataExt;
			ensure!(
				metadata.nlink() == 1
					&& metadata.uid() == unsafe { libc::geteuid() }
					&& metadata.mode() & 0o777 == 0o600,
				"head journal private single-link entry"
			);
		}
		bytes = bytes
			.checked_add(metadata.len())
			.context("head journal quota overflow")?;
		count += 1;
	}
	ensure!(
		count <= 30 && bytes <= 12 * 1024 * 1024,
		"fixed head journal count/byte quota exceeded"
	);
	Ok(())
}

/// Large fixed input/score bytes have their own four-name journal scope.
/// Generic JSON read/write and all two-member artifact quotas remain unchanged.
pub(super) async fn write_binary(
	directory: &Path,
	name: &str,
	bytes: &[u8],
	expected_sha: &str,
) -> Result<()> {
	let extent = binary_extent(name)?;
	ensure!(
		bytes.len() == extent && digest(bytes) == expected_sha,
		"head binary write identity"
	);
	let destination = directory.join(name);
	if exists(directory, name).await? {
		let old =
			rea_files::read_private_bounded(&destination, &[directory.to_owned()], extent as u64)
				.await?;
		ensure!(old == bytes, "immutable head binary cannot be replaced");
		return Ok(());
	}
	binary_quota(directory, bytes.len()).await?;
	let temporary = directory.join(format!(".pending-{name}"));
	match tokio::fs::symlink_metadata(&temporary).await {
		Ok(metadata) => {
			ensure!(
				metadata.is_file() && !metadata.file_type().is_symlink(),
				"invalid pending head binary"
			);
			#[cfg(unix)]
			{
				use std::os::unix::fs::MetadataExt;
				ensure!(
					metadata.nlink() == 1
						&& metadata.uid() == unsafe { libc::geteuid() }
						&& metadata.mode() & 0o777 == 0o600,
					"pending head binary must be privately owned"
				);
			}
			tokio::fs::remove_file(&temporary).await?;
		}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => return Err(error.into()),
	}
	let mut file = create_private(&temporary).await?;
	file.write_all(bytes).await?;
	file.sync_all().await?;
	drop(file);
	rename_exclusive(&temporary, &destination).await?;
	tokio::fs::File::open(directory).await?.sync_all().await?;
	let readback =
		rea_files::read_private_bounded(&destination, &[directory.to_owned()], extent as u64)
			.await?;
	ensure!(readback == bytes, "complete head binary readback differs");
	Ok(())
}

pub(super) async fn packet(directory: &Path, saved: &Saved) -> Result<Vec<u8>> {
	let raw = rea_files::read_private_bounded(
		&directory.join("avhead-packet.bin"),
		&[directory.to_owned()],
		kernel::profile::PACKET_BYTES as u64,
	)
	.await?;
	ensure!(
		digest(&raw) == saved.plan.input.packet_sha256,
		"retained head packet identity differs"
	);
	let _ = kernel::profile::validate(&raw).map_err(anyhow::Error::msg)?;
	Ok(raw)
}

pub(super) async fn output_bytes(
	directory: &Path,
	phase: Phase,
	observation: &Value,
) -> Result<Vec<u8>> {
	let raw = rea_files::read_private_bounded(
		&directory.join(score_name(phase)),
		&[directory.to_owned()],
		kernel::profile::SCORE_BYTES as u64,
	)
	.await?;
	ensure!(
		raw.len() == kernel::profile::SCORE_BYTES
			&& observation["score_sha256"] == digest(&raw)
			&& observation["score_bytes"] == raw.len(),
		"complete retained head score identity differs"
	);
	ensure!(
		raw.chunks_exact(4)
			.all(|word| f32::from_le_bytes([word[0], word[1], word[2], word[3]]).is_finite()),
		"retained score contains a nonfinite value"
	);
	Ok(raw)
}

fn validate_group_metrics(value: &Value, role: model::Role, held: bool) -> Result<()> {
	let expected = match (held, role) {
		(false, model::Role::Parent) => kernel::metrics::DEV_PARENT,
		(false, model::Role::Selected) => kernel::metrics::DEV_SELECTED,
		(true, model::Role::Parent) => kernel::metrics::HELD_PARENT,
		(true, model::Role::Selected) => kernel::metrics::HELD_SELECTED,
	};
	let rows = if held { 1311 } else { 1147 };
	let excluded = if held { 96 } else { 84 };
	ensure!(
		value["rows"] == rows
			&& value["excluded_future_rows"] == excluded
			&& value["maximum_logit_error"] == kernel::metrics::LOGIT_TOLERANCE
			&& value["maximum_metric_error"] == kernel::metrics::METRIC_TOLERANCE
			&& value["groups"].as_object().is_some_and(|v| v.len() == 3),
		"fixed head metric scope differs"
	);
	let mut count_match = true;
	let mut max_metric = 0.0f64;
	for (name, reference) in kernel::metrics::GROUP_NAMES.iter().zip(expected) {
		let group = &value["groups"][*name];
		let n = group["n"].as_u64().context("metric group extent")?;
		let correct = group["correct"]
			.as_u64()
			.context("metric integer correct count")?;
		let nll = group["nll"].as_f64().context("metric NLL")?;
		let top1 = group["top1"].as_f64().context("metric top1")?;
		ensure!(
			n == reference.n as u64
				&& correct <= n
				&& nll.is_finite()
				&& nll >= 0.0
				&& nll == f64::from(nll as f32)
				&& top1.is_finite()
				&& (0.0..=1.0).contains(&top1)
				&& top1 == f64::from(correct as f32 / n as f32),
			"fixed head F32 metric count or finite value differs"
		);
		count_match &= correct == reference.correct as u64;
		max_metric = max_metric.max((nll - f64::from(reference.nll)).abs());
		max_metric = max_metric.max((top1 - f64::from(reference.top1)).abs());
	}
	let error = value["max_logit_error"]
		.as_f64()
		.context("full logit maximum error")?;
	let mismatches = value["argmax_mismatches"]
		.as_u64()
		.context("argmax mismatch count")?;
	ensure!(
		error.is_finite()
			&& error >= 0.0
			&& mismatches <= rows as u64
			&& value["max_metric_error"] == max_metric
			&& value["expected_count_match"] == count_match,
		"fixed head parity summary differs"
	);
	let passed = error <= kernel::metrics::LOGIT_TOLERANCE
		&& mismatches == 0
		&& max_metric <= kernel::metrics::METRIC_TOLERANCE
		&& count_match;
	ensure!(
		value["passed"] == passed,
		"head parity decision differs from frozen gates"
	);
	Ok(())
}

pub(super) async fn validate_observation(
	directory: &Path,
	saved: &Saved,
	phase: Phase,
	observed: &Value,
) -> Result<()> {
	let _ = output_bytes(directory, phase, observed).await?;
	ensure!(
		observed["schema"] == "hepta.avtext-head.fixed-score-observation.v1"
			&& observed["function"] == serde_json::to_value(phase.function(saved))?
			&& observed["score_words"] == kernel::profile::SCORE_WORDS
			&& observed["layout"] == "dev1147x72_then_held1311x72_f32le_v1"
			&& observed["wall_seconds"]
				.as_f64()
				.is_some_and(|v| v.is_finite() && v >= 0.0)
			&& observed["counts"]
				== json!({"forward_attempts":1,"forward_completed":1,
			"query_rows":2458,"text_rows":72,"projection_calls":3,"similarity_calls":2,
			"linear_scalar_products":107483136,"unit_square_products":647680,
			"score_scales":176976,"decoded_labels":2458,"quality_loss_rows":2278,
			"gradient_steps":0,"model_fits":0,"encoder_forwards":0,"new_torch_projections":0}),
		"saved head observation differs from the original complete function or budget"
	);
	validate_group_metrics(&observed["dev"], phase.function(saved).role, false)?;
	validate_group_metrics(&observed["held"], phase.function(saved).role, true)?;
	ensure!(
		observed["parity_passed"]
			== (observed["dev"]["passed"] == true && observed["held"]["passed"] == true),
		"head combined parity gate differs"
	);
	Ok(())
}

pub(super) async fn validate_result(
	directory: &Path,
	saved: &Saved,
	phase: Phase,
	value: &Value,
) -> Result<()> {
	ensure!(
		value["schema"] == "hepta.avtext-head.phase-result.v1"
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
		"saved AVText head phase identity differs"
	);
	if value["completed"] == true {
		validate_observation(directory, saved, phase, &value["observation"]).await?;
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
	let name = format!("avhead-{}-result.json", phase.name());
	if !exists(directory, &name).await? {
		return Ok(Value::Null);
	}
	ensure!(
		read(
			directory,
			&format!("avhead-{}-charge.json", phase.name()),
			4096
		)
		.await? == phase.charge(saved)?,
		"phase result lacks its original nonrefundable charge"
	);
	let result = read(directory, &name, PHASE_BYTES).await?;
	validate_result(directory, saved, phase, &result).await?;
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
		"AVText head result without original charge"
	);
	validate_result(directory, saved, phase, value).await?;
	write(
		directory,
		&format!("avhead-{}-result.json", phase.name()),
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
					&format!("avhead-{}-charge.json", phase.name()),
					4096
				)
				.await? == phase.charge(saved)?,
				"original AVText head phase charge changed"
			);
			reserved += 1;
		}
		let value = recorded(directory, saved, phase).await?;
		let done = value["completed"] == true;
		completed += usize::from(done);
		uncertain |= charged && !done;
		phases.push(json!({"phase":phase,"charged":charged,"complete_head_forward_observed":done,
			"within_original_deadline":value["within_original_deadline"],"partial_work_unknown":charged && !done,
			"result_path":if value.is_null() {Value::Null} else {json!(directory.join(format!("avhead-{}-result.json",phase.name())))},
			"result_sha256":if value.is_null() {Value::Null} else {json!(digest(&serde_json::to_vec(&value)?))},
			"score_sha256":value["observation"]["score_sha256"],"error":value["error"]}));
	}
	Ok(
		json!({"schema":"hepta.avtext-head.cost-ledger.v1","phases":phases,"reserved_phase_count":reserved,
		"reserved_forward_cap":reserved,"completed_forward_calls_with_durable_results":completed,
		"unobserved_partial_work_possible":uncertain,"maximum_forward_calls":3,"linear_scalar_products_per_phase":107483136,
		"maximum_linear_scalar_products":322449408,"encoder_forwards":0,"new_torch_projections":0,
		"pure_byte_finite_and_metadata_validation_can_repeat_without_new_forward":true,
		"optimizer_steps":0,"phase_refunds":false,"charged_phase_replayed":false,
		"original_roundtrip_preparation_wall_seconds":saved.preparation_wall_seconds,
		"standalone_prepare_cost_included_here":false}),
	)
}
