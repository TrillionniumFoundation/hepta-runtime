// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One authenticated 24,576-word projection head over the original AVText container.
//! The canonical parent decoder and the generic 1024-word editor remain unchanged.

use super::*;

pub(super) const MODEL_BYTES: usize = 3_262_764;
pub(super) const HEADER_BYTES: usize = 10_200;
pub(super) const HEAD_OFFSET: usize = 3_111_084;
pub(super) const HEAD_BYTES: usize = 98_304;
pub(super) const HEAD_WORDS: usize = 24_576;
pub(super) const HEAD_NAME: &str = "out.1.weight";
pub(super) const PARENT_SHA: &str =
	"255031c5ddab84733967a3dc595c6075dbfce0e4b1f912e50e03b311c466b94b";
pub(super) const HEADER_SHA: &str =
	"244b6331ce0e978c2fc5a153c064922e5c11b41e784e07224ae52b9217f3dc73";
pub(super) const PARENT_HEAD_SHA: &str =
	"924d85cd40b5bc7896d15c1ecdc4c8a9274e7bd0c33ede264e88e5bdcb5950c9";
pub(super) const SELECTED_HEAD_SHA: &str =
	"0a79c170795c7e7a0ef21a599420e4be157a3e402245d49e12b1982fc94acefd";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
	Parent,
	Selected,
}

impl Role {
	pub fn head_sha(self) -> &'static str {
		match self {
			Self::Parent => PARENT_HEAD_SHA,
			Self::Selected => SELECTED_HEAD_SHA,
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Function {
	pub schema: String,
	pub artifact_sha256: String,
	pub canonical_parent_sha256: String,
	pub head_payload_sha256: String,
	pub role: Role,
	pub tensor_name: String,
	pub tensor_shape: [usize; 2],
	pub frozen_prefix_packet_sha256: String,
	pub evaluator_source_sha256: String,
	pub projection_contract: String,
	pub target_contract: String,
	pub route: String,
}

impl Function {
	pub fn new(artifact: String, role: Role, packet_sha: &str, evaluator_source: &str) -> Self {
		Self {
			schema: "hepta.avtext-head.frozen-prefix-function.v1".into(),
			artifact_sha256: artifact,
			canonical_parent_sha256: PARENT_SHA.into(),
			head_payload_sha256: role.head_sha().into(),
			role,
			tensor_name: HEAD_NAME.into(),
			tensor_shape: [256, 96],
			frozen_prefix_packet_sha256: packet_sha.into(),
			evaluator_source_sha256: evaluator_source.into(),
			projection_contract:
				"f32_split_query_and_text_projection_unit_eps1e-12_similarity_times12_v1".into(),
			target_contract:
				"original_beta_s4_rotate_labels_for_tasks_le4_current4_past_lt4_protected_ge6_v1"
					.into(),
			route: "fixed_seed137_cached_dev1147_held1311_text72_projection_head_v1".into(),
		}
	}

	pub fn validate(&self) -> Result<()> {
		for value in [
			&self.artifact_sha256,
			&self.frozen_prefix_packet_sha256,
			&self.evaluator_source_sha256,
		] {
			ensure!(
				crate::mcp::weight_config::valid_sha256(value),
				"fixed head function digest"
			);
		}
		ensure!(
			self == &Self::new(
				self.artifact_sha256.clone(),
				self.role,
				&self.frozen_prefix_packet_sha256,
				&self.evaluator_source_sha256,
			) && (self.role != Role::Parent || self.artifact_sha256 == PARENT_SHA),
			"head function differs from its closed source, shape, row, target or projection contract"
		);
		Ok(())
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct CompactMember {
	pub tensor_name: String,
	pub shape: [usize; 2],
	pub file_offset: u64,
	pub byte_length: u64,
	pub before_after_hex: String,
}

fn finite_words(raw: &[u8]) -> Result<Vec<f32>> {
	ensure!(raw.len() == HEAD_BYTES, "fixed head payload extent");
	let values = raw
		.chunks_exact(4)
		.map(|word| f32::from_le_bytes([word[0], word[1], word[2], word[3]]))
		.collect::<Vec<_>>();
	ensure!(
		values.iter().all(|value| value.is_finite()),
		"nonfinite fixed head word"
	);
	Ok(values)
}

fn header(raw: &[u8]) -> Result<()> {
	ensure!(
		raw.len() == MODEL_BYTES,
		"complete fixed AVText container extent"
	);
	let length = u64::from_le_bytes(raw[..8].try_into()?);
	ensure!(
		length == HEADER_BYTES as u64 && digest(&raw[8..8 + HEADER_BYTES]) == HEADER_SHA,
		"the complete authenticated 126-tensor directory changed"
	);
	Ok(())
}

fn parent(raw: &[u8]) -> Result<()> {
	header(raw)?;
	ensure!(
		digest(raw) == PARENT_SHA
			&& digest(&raw[HEAD_OFFSET..HEAD_OFFSET + HEAD_BYTES]) == PARENT_HEAD_SHA,
		"canonical complete parent or original projection head differs"
	);
	let _ = finite_words(&raw[HEAD_OFFSET..HEAD_OFFSET + HEAD_BYTES])?;
	Ok(())
}

/// The compact representation is internal to this exact tensor and byte range.
/// It never becomes a generic caller-selected edit list.
pub(super) fn pair_bytes(members: &[CompactMember]) -> Result<(Vec<u8>, Vec<u8>)> {
	ensure!(
		members.len() == 1,
		"one fixed projection-head member required"
	);
	let member = &members[0];
	ensure!(
		member.tensor_name == HEAD_NAME
			&& member.shape == [256, 96]
			&& member.file_offset == HEAD_OFFSET as u64
			&& member.byte_length == HEAD_BYTES as u64
			&& member.before_after_hex.len() == HEAD_WORDS * 16
			&& member
				.before_after_hex
				.bytes()
				.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
		"fixed head compact scope, layout or canonical encoding differs"
	);
	let mut before = Vec::with_capacity(HEAD_BYTES);
	let mut after = Vec::with_capacity(HEAD_BYTES);
	for pair in member.before_after_hex.as_bytes().chunks_exact(16) {
		before.extend_from_slice(&weight_tensor::unhex(std::str::from_utf8(&pair[..8])?)?);
		after.extend_from_slice(&weight_tensor::unhex(std::str::from_utf8(&pair[8..])?)?);
	}
	ensure!(
		digest(&before) == PARENT_HEAD_SHA && digest(&after) == SELECTED_HEAD_SHA,
		"only the original sealed index5 gain7/32 head is admitted"
	);
	let _ = finite_words(&before)?;
	let _ = finite_words(&after)?;
	Ok((before, after))
}

pub(super) fn pairs(members: &[CompactMember]) -> Result<Vec<(f32, f32)>> {
	let (before, after) = pair_bytes(members)?;
	Ok(finite_words(&before)?
		.into_iter()
		.zip(finite_words(&after)?)
		.collect())
}

pub(super) fn compile(
	parent_bytes: &[u8],
	selected_head: &[u8],
	original_w0: &[u8],
) -> Result<(Vec<CompactMember>, Vec<u8>)> {
	parent(parent_bytes)?;
	ensure!(
		original_w0.len() == HEAD_BYTES
			&& digest(original_w0)
				== "ce4f5c1d22af0c249530d38bba2fd6505e0a7f6b45bd415d7a7da8f7df350dc6",
		"original source W0 identity differs"
	);
	for output in 0..256 {
		for input in 0..96 {
			let source = 4 * (input * 256 + output);
			let native = HEAD_OFFSET + 4 * (output * 96 + input);
			ensure!(
				parent_bytes[native..native + 4] == original_w0[source..source + 4],
				"source W0 and admitted native parent differ after exact word transpose"
			);
		}
	}
	ensure!(
		selected_head.len() == HEAD_BYTES && digest(selected_head) == SELECTED_HEAD_SHA,
		"selected head bytes differ from the sealed original candidate"
	);
	let _ = finite_words(selected_head)?;
	let before = &parent_bytes[HEAD_OFFSET..HEAD_OFFSET + HEAD_BYTES];
	let mut encoded = String::with_capacity(HEAD_WORDS * 16);
	for (left, right) in before.chunks_exact(4).zip(selected_head.chunks_exact(4)) {
		encoded.push_str(&hex(left));
		encoded.push_str(&hex(right));
	}
	let members = vec![CompactMember {
		tensor_name: HEAD_NAME.into(),
		shape: [256, 96],
		file_offset: HEAD_OFFSET as u64,
		byte_length: HEAD_BYTES as u64,
		before_after_hex: encoded,
	}];
	let _ = pair_bytes(&members)?;
	let mut candidate = parent_bytes.to_vec();
	candidate[HEAD_OFFSET..HEAD_OFFSET + HEAD_BYTES].copy_from_slice(selected_head);
	ensure!(
		candidate[..HEAD_OFFSET] == parent_bytes[..HEAD_OFFSET]
			&& candidate[HEAD_OFFSET + HEAD_BYTES..] == parent_bytes[HEAD_OFFSET + HEAD_BYTES..],
		"every header and outside-head byte must be preserved"
	);
	Ok((members, candidate))
}

pub(super) fn expand(
	members: &[CompactMember],
	source_bytes: u64,
	inverse: bool,
) -> Result<Vec<ByteChange>> {
	ensure!(
		source_bytes == MODEL_BYTES as u64,
		"fixed complete head container extent"
	);
	let (before, after) = pair_bytes(members)?;
	let (before, after) = if inverse {
		(after, before)
	} else {
		(before, after)
	};
	Ok(before
		.chunks_exact(4)
		.zip(after.chunks_exact(4))
		.enumerate()
		.map(|(index, (left, right))| ByteChange {
			index: index as u64,
			file_offset: (HEAD_OFFSET + 4 * index) as u64,
			expected_hex: hex(left),
			replacement_hex: hex(right),
		})
		.collect())
}

/// A candidate is authenticated by restoring only its sealed original head in memory
/// and matching the entire canonical container. The old parent-only decoder is not relaxed.
pub(super) fn bind(raw: &[u8], function: &Function, members: &[CompactMember]) -> Result<Vec<f32>> {
	function.validate()?;
	header(raw)?;
	ensure!(
		digest(raw) == function.artifact_sha256,
		"complete head artifact identity differs"
	);
	let (before, after) = pair_bytes(members)?;
	let actual_head = &raw[HEAD_OFFSET..HEAD_OFFSET + HEAD_BYTES];
	ensure!(
		digest(actual_head) == function.head_payload_sha256,
		"actual projection head differs from the complete function capsule"
	);
	match function.role {
		Role::Parent => parent(raw)?,
		Role::Selected => {
			ensure!(
				actual_head == after.as_slice(),
				"actual selected head bytes differ"
			);
			let mut restored = raw.to_vec();
			restored[HEAD_OFFSET..HEAD_OFFSET + HEAD_BYTES].copy_from_slice(&before);
			parent(&restored)?;
		}
	}
	finite_words(actual_head)
}

// Preserve the original Instant/BOOTTIME/wall intersection, including suspend.
#[derive(Clone, Copy)]
pub(super) struct DispatchWindow {
	pub instant_deadline: std::time::Instant,
	pub original_boottime_nanoseconds: u64,
	pub boottime_deadline_nanoseconds: u64,
	pub created_unix_ms: u64,
	pub expires_unix_ms: u64,
}

#[cfg(target_os = "linux")]
pub(super) fn boottime_nanoseconds() -> Result<u64> {
	let mut value = libc::timespec {
		tv_sec: 0,
		tv_nsec: 0,
	};
	// The initialized timespec is exclusively borrowed by this nonblocking call.
	let status = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) };
	if status != 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	ensure!(
		value.tv_sec >= 0 && (0..1_000_000_000).contains(&value.tv_nsec),
		"invalid AVText head kernel boottime"
	);
	u64::try_from(value.tv_sec)?
		.checked_mul(1_000_000_000)
		.and_then(|seconds| seconds.checked_add(value.tv_nsec as u64))
		.context("AVText head kernel boottime overflow")
}

#[cfg(not(target_os = "linux"))]
pub(super) fn boottime_nanoseconds() -> Result<u64> {
	anyhow::bail!("AVText head dispatch requires the original Linux boot clock")
}

impl DispatchWindow {
	pub fn check_at(
		&self,
		instant: std::time::Instant,
		boottime_nanoseconds: u64,
		wall_unix_ms: u64,
	) -> Result<()> {
		ensure!(
			instant < self.instant_deadline
				&& boottime_nanoseconds >= self.original_boottime_nanoseconds
				&& boottime_nanoseconds < self.boottime_deadline_nanoseconds
				&& wall_unix_ms >= self.created_unix_ms
				&& wall_unix_ms < self.expires_unix_ms,
			"original AVText head dispatch window expired or moved backward after its nonrefundable charge"
		);
		Ok(())
	}

	pub fn check(&self) -> Result<()> {
		let boot = boottime_nanoseconds()?;
		let wall = journal::now_ms()?;
		self.check_at(std::time::Instant::now(), boot, wall)
	}
}

pub(super) struct Measured {
	pub observation: Value,
	pub scores: Vec<u8>,
}

fn evaluation(value: &kernel::metrics::Evaluation) -> Value {
	let groups = kernel::metrics::GROUP_NAMES.iter().zip(value.groups).map(|(name, group)|
		((*name).to_owned(), json!({"n":group.n,"correct":group.correct,"nll":f64::from(group.nll),"top1":f64::from(group.top1)}))
	).collect::<serde_json::Map<_,_>>();
	json!({"rows":value.rows,"excluded_future_rows":value.excluded_future_rows,"groups":groups,
		"max_logit_error":value.max_logit_error,"argmax_mismatches":value.argmax_mismatches,
		"max_metric_error":value.max_metric_error,"expected_count_match":value.expected_count_match,
		"maximum_logit_error":kernel::metrics::LOGIT_TOLERANCE,
		"maximum_metric_error":kernel::metrics::METRIC_TOLERANCE,"passed":value.passed})
}

pub(super) fn forward(
	raw: &[u8],
	packet: &[u8],
	function: &Function,
	members: &[CompactMember],
	dispatch_window: DispatchWindow,
) -> Result<Measured> {
	function.validate()?;
	ensure!(
		digest(packet) == function.frozen_prefix_packet_sha256
			&& function.evaluator_source_sha256 == kernel::source_identity(),
		"actual frozen input or compiled evaluator differs from the complete function"
	);
	let head = bind(raw, function, members)?;
	let input =
		kernel::bind(packet, &head, function.role == Role::Selected).map_err(anyhow::Error::msg)?;
	// All byte authentication, queue time and numeric input decode are charged.
	// The only scientific call begins after this last synchronous window check.
	dispatch_window.check()?;
	let started = std::time::Instant::now();
	let output = kernel::evaluate(&input).map_err(anyhow::Error::msg)?;
	ensure!(
		output.score_bytes.len() == kernel::profile::SCORE_BYTES
			&& output.selected == (function.role == Role::Selected),
		"fixed score output extent or role"
	);
	let observation = json!({"schema":"hepta.avtext-head.fixed-score-observation.v1",
		"function":function,"score_sha256":digest(&output.score_bytes),"score_bytes":output.score_bytes.len(),
		"score_words":kernel::profile::SCORE_WORDS,"layout":"dev1147x72_then_held1311x72_f32le_v1",
		"dev":evaluation(&output.dev),"held":evaluation(&output.held),
		"parity_passed":output.dev.passed && output.held.passed,"wall_seconds":started.elapsed().as_secs_f64(),
		"counts":{"forward_attempts":1,"forward_completed":1,"query_rows":2458,"text_rows":72,
			"projection_calls":3,"similarity_calls":2,"linear_scalar_products":kernel::LINEAR_SCALAR_PRODUCTS,
			"unit_square_products":kernel::UNIT_SQUARE_PRODUCTS,"score_scales":kernel::SCORE_SCALES,
			"decoded_labels":2458,"quality_loss_rows":2278,"gradient_steps":0,"model_fits":0,
			"encoder_forwards":0,"new_torch_projections":0},
		"precision":"F32 dot and unit reductions; F32 exp/ln and pairwise means; no F64 statistic substitution",
		"scope":"Fixed previously observed stage4 selected7/32 cached prefix; not a new encoder or blind holdout."});
	Ok(Measured {
		observation,
		scores: output.score_bytes,
	})
}
