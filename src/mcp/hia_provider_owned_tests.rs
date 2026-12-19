// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic bound-owner and byte-capture controls. No SSH, ELF execution,
//! admission, filesystem owner publication, or native proof is claimed here.
use super::*;
use crate::mcp::hia_worker_release::{canonical_lf, WorkerEntryCapture};
use crate::mcp::runtime::hia_release_owner::ReleaseLeaseSubject;

fn artifact(id: &str, bytes: &[u8]) -> Value {
	json!({"id":id,"sha256":sha256(bytes),"uri":format!("hia://artifacts/{id}")})
}

fn acquisition_arguments() -> Value {
	json!({
		"catalog_sha256":hia_contract::catalog_sha256(),"request_key":"owned-acquire-original",
		"consumer_schema":SLOT_CONSUMER_WIRE,
		"context":{"id":"context","sha256":"c".repeat(64)},
		"target_slot":"main","expected_current":{"generation":"1","epoch":"2"},
		"expected_artifact":artifact("synthetic-native",b"synthetic-not-ELF"),
	})
}

fn completed(tool: &str, request: &Value, result: Value) -> Value {
	json!({
		"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":format!("r-{}",sha256(&canonical(&json!({"tool":tool,"arguments":request})).unwrap())),
		"status":"completed","result":result,
	})
}

fn fixture() -> (RuntimeConfig, FrozenOwner, Value) {
	let (mut config, subject, raw) = crate::mcp::hia_worker_release::tests::fixture();
	let subject_sha256 = sha256(raw.as_bytes());
	let ledger = crate::mcp::runtime::hia_release_ledger::tests::fixture_capture(
		&mut config,
		&subject,
		&subject_sha256,
	);
	let arguments = acquisition_arguments();
	let prepared = prepare_request(
		&config,
		"hia_slot_acquire",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let authority = Authority::capture(&config).unwrap();
	let capture = WorkerEntryCapture {
		subject_json: raw,
		subject_sha256: subject_sha256.clone(),
		profile_json: String::from_utf8(
			canonical(&serde_json::to_value(&prepared.profile).unwrap()).unwrap(),
		)
		.unwrap(),
	};
	let lease_subject = ReleaseLeaseSubject {
		subject_sha256,
		collection_sha256: subject.collection.sha256,
		inventory_sha256: subject.worker.inventory_sha256,
		authority_sha256: sha256(&canonical(&serde_json::to_value(&authority).unwrap()).unwrap()),
	};
	let owner = FrozenOwner {
		schema: "hepta.hia.worker-release-request-owner.v1".into(),
		owner_key: prepared.params.idempotency_key.clone().unwrap(),
		job_id: "synthetic-original-acquisition".into(),
		authority,
		tool: "hia_slot_acquire".into(),
		transport_arguments: arguments.clone(),
		prepared,
		capture,
		lease_subject,
		terminal: None,
		ledger,
	};
	owner.validate().unwrap();
	let lease = json!({
		"id":"lease-original","slot":"main","generation":"1","artifact":arguments["expected_artifact"],
	});
	let response = completed(
		"hia_slot_acquire",
		&arguments,
		json!({
			"consumer_schema":SLOT_CONSUMER_WIRE,"observation_scope":"original_request",
			"current_at_acquisition":arguments["expected_current"],"lease":lease,"lease_active_at_acquisition":true,
		}),
	);
	(config, owner, response)
}

fn issued() -> (RuntimeConfig, OwnedSlot) {
	let (config, owner, response) = fixture();
	// A fixture digest is explicitly synthetic. Production obtains this only
	// from the existing locked OwnerLock::retained_sha256 byte capture.
	let digest = sha256(&serde_json::to_vec(&owner).unwrap());
	let slot = OwnedSlot::issue(owner, digest, &response, &config).unwrap();
	(config, slot)
}

fn owner_for(config: &RuntimeConfig, slot: &OwnedSlot, tool: &str, request: Value) -> FrozenOwner {
	let mut owner = slot.binding.acquisition.clone();
	owner.tool = tool.to_owned();
	owner.transport_arguments = request.clone();
	owner.prepared = prepare_request(config, tool, request, Path::new("/controller")).unwrap();
	owner.owner_key = owner.prepared.params.idempotency_key.clone().unwrap();
	owner.job_id = format!("synthetic-original-{tool}");
	owner.validate().unwrap();
	owner
}

fn selected(slot: &OwnedSlot) -> SelectedRelease {
	let original = &slot.binding.acquisition;
	SelectedRelease {
		profile: original.prepared.profile.clone(),
		capture: original.capture.clone(),
		ledger: original.ledger.clone(),
		terminal: original.terminal.clone(),
	}
}

fn arguments() -> Vec<Argument> {
	vec![
		Argument {
			kind: BufferKind::Read,
			bytes: vec![0, 255, 128],
		},
		Argument {
			kind: BufferKind::Mutable,
			bytes: vec![1, 2],
		},
		Argument {
			kind: BufferKind::Mutable,
			bytes: vec![0; 64],
		},
	]
}

fn invoke_request(slot: &OwnedSlot) -> Value {
	let mut request = slot.request("hia_slot_invoke", "owned-invoke-original");
	request["function"] = json!("f0");
	request["arguments"] = snapshots(&arguments()).unwrap();
	request
}

fn buffer(index: usize, kind: &str, bytes: &[u8]) -> Value {
	json!({"argument":index,"kind":kind,"byte_length":bytes.len(),"sha256":sha256(bytes),
		"artifact":artifact(&format!("buffer-{index}"),bytes)})
}

fn invocation_fixture() -> (Value, Value, Vec<u8>) {
	let (_, slot) = issued();
	let request = invoke_request(&slot);
	let rows = json!([
		buffer(0, "readbuf", &[0, 255, 128]),
		buffer(1, "mutbuf", &[3, 4]),
		buffer(2, "mutbuf", &[0; 64]),
	]);
	let invocation = json!({
		"status":"returned","values":[7],"generation":"1",
		"artifact":slot.binding.lease["artifact"],"termination_confirmed":true,"buffers":rows,
	});
	let receipt = json!({
		"schema":"hepta.hia.agent.slot-consumer-observation.v1","consumer_schema":SLOT_CONSUMER_WIRE,
		"context":request["context"],
		"request_digest":sha256(&canonical(&json!({"tool":"hia_slot_invoke","arguments":request})).unwrap()),
		"lease":slot.binding.lease,"function":"f0","arguments_sha256":sha256(&canonical(&request["arguments"]).unwrap()),
		"invocation":invocation,
	});
	let bytes = canonical_lf(&receipt).unwrap();
	let response = completed(
		"hia_slot_invoke",
		&request,
		json!({
			"consumer_schema":SLOT_CONSUMER_WIRE,"observation_scope":"original_request",
			"lease":slot.binding.lease,"function":"f0","status":"returned","values":[7],
			"termination_confirmed":true,"buffers":rows,"observation_receipt":artifact("receipt",&bytes),
		}),
	);
	(request, response, bytes)
}

fn page(
	reader: &ArtifactRead,
	content: &str,
	encoding: &str,
	next: Option<&str>,
) -> (Value, Value) {
	let request = reader.request(&hia_contract::catalog_sha256());
	let response = completed(
		"hia_read",
		&request,
		json!({
			"artifact":reader.artifact,"encoding":encoding,"content":content,"next_cursor":next,
		}),
	);
	(request, response)
}

fn cursor(artifact: &Value, offset: usize) -> String {
	format!(
		"page-{}",
		sha256(&canonical(&json!({"artifact":artifact,"offset":offset})).unwrap())
	)
}

#[test]
fn owned_slot_issue_requires_complete_current_owner_and_exact_acquisition() {
	let (config, owner, response) = fixture();
	let digest = sha256(&serde_json::to_vec(&owner).unwrap());
	OwnedSlot::issue(owner.clone(), digest.clone(), &response, &config).unwrap();
	for (pointer, value) in [
		("/result/lease/artifact/sha256", json!("d".repeat(64))),
		("/result/current_at_acquisition/epoch", json!("3")),
		("/request_id", json!("r-different")),
	] {
		let mut changed = response.clone();
		*changed.pointer_mut(pointer).unwrap() = value;
		assert!(
			OwnedSlot::issue(owner.clone(), digest.clone(), &changed, &config).is_err(),
			"{pointer}"
		);
	}
	let mut changed_owner = owner.clone();
	changed_owner.capture.profile_json.push(' ');
	assert!(OwnedSlot::issue(changed_owner, digest.clone(), &response, &config).is_err());
	assert!(OwnedSlot::issue(owner, "invalid-digest".into(), &response, &config).is_err());
}

#[test]
fn owned_slot_unknown_and_rejected_never_become_a_capability() {
	for status in ["accepted", "unknown"] {
		let response = json!({"status":status,"operation":{"job_id":"same-original"}});
		let observed = noncomplete::<OwnedSlot>("hia_slot_acquire", &response)
			.unwrap()
			.unwrap();
		match observed {
			Observation::AwaitOriginal {
				tool,
				response: kept,
			} => {
				assert_eq!(tool, "hia_slot_acquire");
				assert_eq!(kept, response);
			}
			_ => panic!("unconfirmed acquisition acquired a capability"),
		}
	}
	let response = json!({"status":"rejected","error":{"code":"synthetic-refusal"}});
	assert!(matches!(
		noncomplete::<OwnedSlot>("hia_slot_acquire", &response).unwrap(),
		Some(Observation::Rejected { .. })
	));
	assert!(noncomplete::<OwnedSlot>("hia_slot_acquire", &json!({"status":"succeeded"})).is_err());
}

#[test]
fn owned_slot_constraint_binds_whole_selected_release_and_authority() {
	let (config, slot) = issued();
	let request = invoke_request(&slot);
	let constraint = Constraint::SameRelease(&slot.binding);
	constraint
		.check_selection(&selected(&slot), "hia_slot_invoke", &request, &config)
		.unwrap();
	for field in [
		"backend_sha256",
		"worker_sha256",
		"native_helpers_sha256",
		"timeout_seconds",
	] {
		let mut changed = selected(&slot);
		let mut profile = serde_json::to_value(&changed.profile).unwrap();
		profile[field] = if field == "timeout_seconds" {
			json!(121)
		} else {
			json!("d".repeat(64))
		};
		changed.profile = serde_json::from_value(profile).unwrap();
		assert!(
			constraint
				.check_selection(&changed, "hia_slot_invoke", &request, &config)
				.is_err(),
			"{field}"
		);
	}
	let mut changed = selected(&slot);
	changed.capture.subject_json.push(' ');
	assert!(constraint
		.check_selection(&changed, "hia_slot_invoke", &request, &config)
		.is_err());
	let mut changed = selected(&slot);
	changed.ledger.config_json.push(' ');
	assert!(constraint
		.check_selection(&changed, "hia_slot_invoke", &request, &config)
		.is_err());
	let mut moved = config.clone();
	moved.state_dir = Path::new("/different-controller").to_owned();
	assert!(constraint
		.check_selection(&selected(&slot), "hia_slot_invoke", &request, &moved)
		.is_err());
}

#[test]
fn owned_slot_original_owner_observation_survives_execution_revocation_only() {
	let (mut config, slot) = issued();
	let request = invoke_request(&slot);
	let owner = owner_for(&config, &slot, "hia_slot_invoke", request.clone());
	let constraint = Constraint::SameRelease(&slot.binding);
	constraint
		.check_owner(&owner, "hia_slot_invoke", &request, &config)
		.unwrap();
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	constraint
		.check_owner(&owner, "hia_slot_invoke", &request, &config)
		.unwrap();
	config.hosts.get_mut("worker").unwrap().ssh_target = "different-host".into();
	assert!(constraint
		.check_owner(&owner, "hia_slot_invoke", &request, &config)
		.is_err());
}

#[test]
fn owned_slot_changed_key_body_lease_and_context_are_refused() {
	let (config, slot) = issued();
	let request = invoke_request(&slot);
	let owner = owner_for(&config, &slot, "hia_slot_invoke", request.clone());
	for pointer in [
		"/request_key",
		"/function",
		"/lease/id",
		"/lease/artifact/sha256",
		"/context/id",
	] {
		let mut changed = request.clone();
		*changed.pointer_mut(pointer).unwrap() = json!("different");
		assert!(
			Constraint::SameRelease(&slot.binding)
				.check_owner(&owner, "hia_slot_invoke", &changed, &config)
				.is_err(),
			"{pointer}"
		);
	}
	for pointer in ["/lease/id", "/context/id"] {
		let mut changed = request.clone();
		*changed.pointer_mut(pointer).unwrap() = json!("different");
		let changed_owner = owner_for(&config, &slot, "hia_slot_invoke", changed.clone());
		assert!(
			Constraint::SameRelease(&slot.binding)
				.check_owner(&changed_owner, "hia_slot_invoke", &changed, &config)
				.is_err(),
			"{pointer}"
		);
	}
}

#[test]
fn owned_slot_readonly_key_is_original_profile_identity_without_new_selection() {
	let (mut config, slot) = issued();
	let reader = ArtifactRead::new(artifact("capture", b"abc"), 3, Some(3)).unwrap();
	let request = reader.request(&slot.binding.acquisition.prepared.profile.catalog_sha256);
	let owner = owner_for(&config, &slot, "hia_read", request.clone());
	let constraint = Constraint::SameRelease(&slot.binding);
	assert_eq!(
		constraint
			.original_read_key("hia_read", &request)
			.unwrap()
			.as_deref(),
		Some(owner.owner_key.as_str())
	);
	let original = constraint.original_read_key("hia_read", &request).unwrap();
	config.hia_worker.as_mut().unwrap().worker_release_sha256 = Some("f".repeat(64));
	config.hia_worker.as_mut().unwrap().catalog_sha256 = "e".repeat(64);
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	assert_eq!(
		constraint.original_read_key("hia_read", &request).unwrap(),
		original
	);
	constraint
		.check_owner(&owner, "hia_read", &request, &config)
		.unwrap();
	let mut changed = request;
	changed["max_bytes"] = json!(1024);
	assert_ne!(
		constraint.original_read_key("hia_read", &changed).unwrap(),
		original
	);
	assert!(Constraint::SelectedOnly
		.original_read_key("hia_read", &changed)
		.unwrap()
		.is_none());
}

#[test]
fn owned_slot_pending_attempt_refuses_rekey_release_and_changed_snapshots() {
	let (_, mut slot) = issued();
	let request = invoke_request(&slot);
	slot.freeze_attempt("hia_slot_invoke", &request).unwrap();
	slot.freeze_attempt("hia_slot_invoke", &request).unwrap();
	let mut changed = request.clone();
	changed["request_key"] = json!("replacement");
	assert!(slot.freeze_attempt("hia_slot_invoke", &changed).is_err());
	changed = request.clone();
	changed["arguments"][1]["bytes_hex"] = json!("ff02");
	assert!(slot.freeze_attempt("hia_slot_invoke", &changed).is_err());
	let release = slot.request("hia_slot_release", "release");
	assert!(slot.freeze_attempt("hia_slot_release", &release).is_err());
	assert_eq!(slot.attempt.as_ref().unwrap().1, request);
}

#[test]
fn owned_slot_confirmed_release_only_allows_same_original_release_observation() {
	let (_, mut slot) = issued();
	let release = slot.request("hia_slot_release", "release");
	slot.released_request = Some(release.clone());
	slot.freeze_attempt("hia_slot_release", &release).unwrap();
	let mut changed = release.clone();
	changed["request_key"] = json!("different-release");
	assert!(slot.freeze_attempt("hia_slot_release", &changed).is_err());
	let invocation = invoke_request(&slot);
	assert!(slot.freeze_attempt("hia_slot_invoke", &invocation).is_err());
}

#[test]
fn owned_slot_input_bound_preserves_original_worker_limit_and_checkpoint_window() {
	let data = vec![Argument {
		kind: BufferKind::Read,
		bytes: vec![0; MAX_OWNED_BYTES],
	}];
	let encoded = snapshots(&data).unwrap();
	assert!(canonical(&encoded).unwrap().len() < MAX_WORKER_BYTES);
	let too_large = vec![Argument {
		kind: BufferKind::Mutable,
		bytes: vec![0; MAX_OWNED_BYTES + 1],
	}];
	assert!(snapshots(&too_large).is_err());
	let checkpoint = vec![
		Argument {
			kind: BufferKind::Read,
			bytes: vec![0; 64 + 32 * 1024],
		},
		Argument {
			kind: BufferKind::Mutable,
			bytes: vec![0; 64 * 1024],
		},
		Argument {
			kind: BufferKind::Mutable,
			bytes: vec![0; 64],
		},
	];
	assert_eq!(
		checkpoint.iter().map(|arg| arg.bytes.len()).sum::<usize>(),
		98_432
	);
	let mut request = invoke_request(&issued().1);
	request["arguments"] = snapshots(&checkpoint).unwrap();
	assert!(canonical(&request).unwrap().len() < MAX_WORKER_BYTES);
	assert_eq!(MAX_WORKER_BYTES, 512 * 1024);
}

#[test]
fn owned_slot_input_buffer_count_is_finite_and_data_only() {
	assert!(snapshots(&[]).is_err());
	let eight: Vec<_> = (0..8)
		.map(|_| Argument {
			kind: BufferKind::Mutable,
			bytes: vec![],
		})
		.collect();
	assert!(snapshots(&eight).is_ok());
	let nine: Vec<_> = (0..9)
		.map(|_| Argument {
			kind: BufferKind::Mutable,
			bytes: vec![],
		})
		.collect();
	assert!(snapshots(&nine).is_err());
	let encoded = snapshots(&arguments()).unwrap();
	assert!(encoded
		.as_array()
		.unwrap()
		.iter()
		.all(|value| value.as_object().unwrap().len() == 1 && value.get("bytes_hex").is_some()));
}

#[test]
fn owned_slot_capture_permutation_is_ordered_but_duplicate_kind_size_tampering_refused() {
	let (_, response, _) = invocation_fixture();
	let result = &response["result"];
	let original = arguments();
	let mut reordered = result.clone();
	reordered["buffers"].as_array_mut().unwrap().swap(0, 2);
	let ordered = validated_buffers(&original, &reordered).unwrap();
	assert_eq!(
		ordered
			.iter()
			.map(|row| row["argument"].as_u64().unwrap())
			.collect::<Vec<_>>(),
		vec![0, 1, 2]
	);
	for (pointer, value) in [
		("/buffers/1/argument", json!(0)),
		("/buffers/1/kind", json!("readbuf")),
		("/buffers/1/byte_length", json!(3)),
		("/buffers/1/byte_length", json!(2.0)),
		("/buffers/0/sha256", json!("d".repeat(64))),
		("/buffers/1/artifact/sha256", json!("e".repeat(64))),
	] {
		let mut changed = result.clone();
		*changed.pointer_mut(pointer).unwrap() = value;
		assert!(validated_buffers(&original, &changed).is_err(), "{pointer}");
	}
	let mut missing = result.clone();
	missing["buffers"].as_array_mut().unwrap().pop();
	assert!(validated_buffers(&original, &missing).is_err());
}

#[test]
fn owned_slot_abi_refusal_and_nonzero_core_code_are_not_success() {
	assert_eq!(
		returned_code(&json!({"status":"returned","values":[7]})).unwrap(),
		7
	);
	assert_eq!(
		returned_code(&json!({"status":"returned","values":[u32::MAX]})).unwrap(),
		u32::MAX
	);
	for result in [
		json!({"status":"abi_rejected","values":[0]}),
		json!({"status":"returned","values":[4294967296_u64]}),
		json!({"status":"returned","values":[0.0]}),
		json!({"status":"returned","values":[]}),
		json!({"status":"returned","values":[0,0]}),
	] {
		assert!(returned_code(&result).is_err());
	}
}

#[test]
fn owned_slot_receipt_binds_full_request_and_captured_invocation() {
	let (request, response, bytes) = invocation_fixture();
	validate_receipt(&request, &response, &bytes).unwrap();
	for pointer in [
		"/context/id",
		"/lease/id",
		"/invocation/generation",
		"/request_digest",
		"/arguments_sha256",
		"/invocation/artifact/sha256",
		"/invocation/buffers/1/sha256",
	] {
		let mut changed: Value = serde_json::from_slice(&bytes).unwrap();
		*changed.pointer_mut(pointer).unwrap() = json!("different");
		let encoded = canonical_lf(&changed).unwrap();
		let mut rebound = response.clone();
		rebound["result"]["observation_receipt"] = artifact("receipt", &encoded);
		assert!(
			validate_receipt(&request, &rebound, &encoded).is_err(),
			"{pointer}"
		);
	}
	let mut corrupt = bytes.clone();
	corrupt.push(b' ');
	assert!(validate_receipt(&request, &response, &corrupt).is_err());
	let duplicate = br#"{"schema":"one","schema":"two"}"#;
	let mut rebound = response.clone();
	rebound["result"]["observation_receipt"] = artifact("receipt", duplicate);
	assert!(validate_receipt(&request, &rebound, duplicate).is_err());
}

#[test]
fn owned_slot_native_refusal_receipt_keeps_status_without_low_word_acceptance() {
	let (request, mut response, bytes) = invocation_fixture();
	response["result"]["status"] = json!("abi_rejected");
	response["result"]["values"] = json!([]);
	let mut receipt: Value = serde_json::from_slice(&bytes).unwrap();
	receipt["invocation"]["status"] = json!("abi_rejected");
	receipt["invocation"]
		.as_object_mut()
		.unwrap()
		.remove("values");
	let bytes = canonical_lf(&receipt).unwrap();
	response["result"]["observation_receipt"] = artifact("receipt", &bytes);
	validate_receipt(&request, &response, &bytes).unwrap();
	assert!(returned_code(&response["result"]).is_err());
}

#[test]
fn owned_slot_readback_reassembles_exact_binary_and_utf8_bytes() {
	let data = [0, 255, 128];
	let mut reader = ArtifactRead::new(artifact("binary", &data), 3, Some(3)).unwrap();
	let (request, response) = page(&reader, "AP+A", "base64", None);
	assert!(reader.push(&request, &response).unwrap());
	assert_eq!(reader.finish().unwrap(), data);
	let data = "资料".as_bytes();
	let mut reader =
		ArtifactRead::new(artifact("utf8", data), data.len(), Some(data.len())).unwrap();
	let (request, response) = page(&reader, "资料", "utf8", None);
	assert!(reader.push(&request, &response).unwrap());
	assert_eq!(reader.finish().unwrap(), data);
}

#[test]
fn owned_slot_readback_validates_exact_artifact_offset_cursor_between_pages() {
	let artifact = artifact("two-pages", b"abcd");
	let mut reader = ArtifactRead::new(artifact.clone(), 4, Some(4)).unwrap();
	let next = cursor(&artifact, 2);
	let (request, response) = page(&reader, "ab", "utf8", Some(&next));
	assert!(!reader.push(&request, &response).unwrap());
	assert_eq!(
		reader.request(&hia_contract::catalog_sha256())["cursor"],
		next
	);
	let (request, response) = page(&reader, "cd", "utf8", None);
	assert!(reader.push(&request, &response).unwrap());
	assert_eq!(reader.finish().unwrap(), b"abcd");
}

#[test]
fn owned_slot_readback_rejects_swapped_artifact_cursor_encoding_and_request() {
	for (pointer, value) in [
		("/result/artifact/id", json!("other")),
		("/result/artifact/sha256", json!("d".repeat(64))),
		("/result/next_cursor", json!("page-wrong")),
		("/request_id", json!("r-wrong")),
	] {
		let a = artifact("capture", b"abcd");
		let mut reader = ArtifactRead::new(a.clone(), 4, Some(4)).unwrap();
		let next = cursor(&a, 2);
		let (request, mut response) = page(&reader, "ab", "utf8", Some(&next));
		*response.pointer_mut(pointer).unwrap() = value;
		assert!(reader.push(&request, &response).is_err(), "{pointer}");
		assert!(reader.bytes.is_empty());
	}
	let a = artifact("capture", b"abcd");
	let mut reader = ArtifactRead::new(a.clone(), 4, Some(4)).unwrap();
	let next = cursor(&a, 2);
	let (request, response) = page(&reader, "ab", "utf8", Some(&next));
	reader.push(&request, &response).unwrap();
	let (request, response) = page(&reader, "Y2Q=", "base64", None);
	assert!(reader.push(&request, &response).is_err());
}

#[test]
fn owned_slot_readback_rejects_noncanonical_base64_without_partial_data() {
	for text in [
		"AA=A", "A===", "AB==", "AAB=", "AA==AAAA", " A==", "AP-A", "AP_A", "A",
	] {
		let mut reader = ArtifactRead::new(artifact("capture", &[0]), 4, None).unwrap();
		let (request, response) = page(&reader, text, "base64", None);
		assert!(reader.push(&request, &response).is_err(), "{text}");
		assert!(reader.bytes.is_empty());
	}
}

#[test]
fn owned_slot_readback_empty_partial_and_final_hash_rules_are_exact() {
	let mut reader = ArtifactRead::new(artifact("empty", b""), 0, Some(0)).unwrap();
	let (request, response) = page(&reader, "", "utf8", None);
	assert!(reader.push(&request, &response).unwrap());
	assert!(reader.finish().unwrap().is_empty());
	let mut reader = ArtifactRead::new(artifact("missing", b"abcd"), 4, Some(4)).unwrap();
	let next = cursor(&reader.artifact, 2);
	let (request, response) = page(&reader, "ab", "utf8", Some(&next));
	assert!(!reader.push(&request, &response).unwrap());
	assert!(reader.finish().is_err());
	let mut reader = ArtifactRead::new(artifact("hash", b"abcd"), 4, Some(4)).unwrap();
	let (request, response) = page(&reader, "abce", "utf8", None);
	assert!(reader.push(&request, &response).unwrap());
	assert!(reader.finish().is_err());
	let mut reader = ArtifactRead::new(artifact("short", b"abc"), 4, Some(4)).unwrap();
	let (request, response) = page(&reader, "abc", "utf8", None);
	assert!(reader.push(&request, &response).unwrap());
	assert!(reader.finish().is_err());
}

#[test]
fn owned_slot_readback_bounds_progress_pages_and_complete_state() {
	let a = artifact("capture", b"a");
	let mut reader = ArtifactRead::new(a.clone(), 1, Some(1)).unwrap();
	let zero = cursor(&a, 0);
	let (request, response) = page(&reader, "", "utf8", Some(&zero));
	assert!(reader.push(&request, &response).is_err());
	let (request, response) = page(&reader, "aa", "utf8", None);
	assert!(reader.push(&request, &response).is_err());
	assert!(reader.bytes.is_empty());
	reader.pages = MAX_PAGES;
	let (request, response) = page(&reader, "a", "utf8", None);
	assert!(reader.push(&request, &response).is_err());
	reader.pages = 0;
	assert!(reader.push(&request, &response).unwrap());
	assert!(reader.push(&request, &response).is_err());
	assert!(ArtifactRead::new(a, MAX_OWNED_BYTES + 1, None).is_err());
}

#[test]
fn completed_phase_owner_pin_refuses_original_job_or_raw_owner_digest_drift() {
	let (_config, owner, _response) = fixture();
	let digest = sha256(&serde_json::to_vec(&owner).unwrap());
	let pin = OriginalOwner::new(&digest, &retained_operation(&owner)).unwrap();
	pin.check(&owner, &digest).unwrap();
	assert!(pin.check(&owner, &"0".repeat(64)).is_err());
	let mut changed = owner;
	changed.job_id = "synthetic-replacement-job".into();
	assert!(pin.check(&changed, &digest).is_err());
	assert!(OriginalOwner::new("bad", &retained_operation(&changed)).is_err());
}

#[test]
fn rejected_observe_original_remains_pending_for_owned_attempt_guards() {
	let response = json!({"status":"rejected","error":{"retry_action":"observe_original"}});
	assert!(matches!(
		noncomplete::<u32>("hia_slot_invoke", &response).unwrap(),
		Some(Observation::AwaitOriginal { .. })
	));
	let response = json!({"status":"rejected","error":{"retry_action":"correct_input"}});
	assert!(matches!(
		noncomplete::<u32>("hia_slot_invoke", &response).unwrap(),
		Some(Observation::Rejected { .. })
	));
}
