// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Data-boundary controls; the synthetic collection is never executed.

use super::*;

/// Build one synthetic persisted body without opening a retained admission API.
/// The original production request/process validators still check every field.
#[cfg(not(hia_c703_native_contract))]
pub(super) fn retained_request_test_fixture(
	subject: &NativeReadSubjectV2,
	profile: &NativeReadProfile,
	entry: &NativeReadEntryContract,
	tool: &str,
	arguments: &Value,
	contract: ContractView,
) -> Result<PreparedNativeRead> {
	if contract.is_current() {
		bail!("test fixture requires a retained catalog");
	}
	let mut worker = ReadWorkerRequest {
		schema: "hia-agent-worker-request-v1".into(),
		tool: tool.into(),
		arguments: arguments.clone(),
		request_sha256: String::new(),
		profile_sha256: hia_contract::sha256(&canonical(&serde_json::to_value(profile)?)?),
		catalog_sha256: profile.identity.catalog_sha256.clone(),
	};
	worker.request_sha256 = hia_contract::sha256(&canonical(&worker_body(&worker))?);
	let prepared = PreparedNativeRead {
		params: process_params(profile, entry, &worker)?,
		worker,
		profile: profile.clone(),
	};
	prepared.validate_frozen(subject, entry, tool, arguments, contract)?;
	Ok(prepared)
}

#[test]
#[cfg(not(hia_c703_native_contract))]
fn retained_body_fixture_cannot_admit_a_new_current_request() {
	let (subject, profile, entry, contract) =
		super::super::hia_native_read_contract::retained_request_test_fixture();
	let arguments = json!({"catalog_sha256":profile.identity.catalog_sha256,
		"artifact":{"id":"native-retained-request-control", "sha256":"1".repeat(64),
			"uri":"hia://artifacts/native-retained-request-control"}, "max_bytes":512});
	let prepared =
		retained_request_test_fixture(&subject, &profile, &entry, "hia_read", &arguments, contract)
			.unwrap();
	let key = ReadWorkerRequest::lookup_key("hia_read", &arguments).unwrap();
	assert_eq!(
		prepared.params.idempotency_key.as_deref(),
		Some(key.as_str())
	);
	assert!(ReadWorkerRequest::new(&profile, "hia_read", &arguments).is_err());
	assert!(PreparedNativeRead::prepare(&subject, &profile, "hia_read", &arguments).is_err());
	assert!(prepared
		.validate_frozen(
			&subject,
			&entry,
			"hia_read",
			&arguments,
			ContractView::current(),
		)
		.is_err());
	let mut changed = arguments.clone();
	changed["max_bytes"] = json!(1024);
	assert!(prepared
		.validate_frozen(&subject, &entry, "hia_read", &changed, contract)
		.is_err());
}

fn setup(
	tool: &str,
) -> (
	NativeReadSubjectV2,
	NativeReadEntryContract,
	PreparedNativeRead,
	Value,
) {
	let (subject, profile) = super::super::hia_native_read_contract::request_test_fixture();
	let artifact = json!({"id":"native-read-contract", "sha256":"1".repeat(64),
		"uri":"hia://artifacts/native-read-contract"});
	let arguments = if tool == "hia_read" {
		json!({"catalog_sha256":profile.identity.catalog_sha256,"artifact":artifact,"max_bytes":512})
	} else {
		json!({"uri":artifact["uri"],"max_bytes":512})
	};
	let entry = subject.entry_contract(&profile).unwrap();
	let prepared = PreparedNativeRead::prepare(&subject, &profile, tool, &arguments).unwrap();
	(subject, entry, prepared, arguments)
}

fn report(prepared: &PreparedNativeRead) -> Value {
	let artifact = if prepared.worker.tool == "hia_read" {
		prepared.worker.arguments["artifact"].clone()
	} else {
		json!({"id":"native-read-contract", "sha256":"1".repeat(64),
			"uri":prepared.worker.arguments["uri"]})
	};
	json!({"schema":"hia-agent-worker-report-v1","tool":prepared.worker.tool,
		"request_sha256":prepared.worker.request_sha256,"profile_sha256":prepared.worker.profile_sha256,
		"catalog_sha256":prepared.worker.catalog_sha256,
		"worker_sha256":prepared.profile.identity.worker_sha256,
		"backend_sha256":prepared.profile.identity.backend_sha256,
		"native_helpers_sha256":prepared.profile.identity.native_helpers_sha256,"complete":true,
		"response":{"contract_version":"hepta.hia.agent-native.v1","request_id":"r-original",
			"status":"completed","result":{"artifact":artifact,"encoding":"utf8",
				"content":"abc","next_cursor":null}}})
}

fn wire(value: &Value) -> Vec<u8> {
	let mut bytes = canonical(value).unwrap();
	bytes.push(b'\n');
	bytes
}

#[test]
fn native_request_fixes_original_argv_environment_input_and_resource_limits() {
	let (subject, entry, prepared, arguments) = setup("hia_read");
	let second =
		PreparedNativeRead::prepare(&subject, &prepared.profile, "hia_read", &arguments).unwrap();
	assert_eq!(
		canonical(&serde_json::to_value(&prepared).unwrap()).unwrap(),
		canonical(&serde_json::to_value(second).unwrap()).unwrap()
	);
	assert_eq!(prepared.params.executable, entry.argv[0]);
	assert_eq!(prepared.params.args, entry.argv[1..]);
	assert_eq!(prepared.params.env.len(), 4);
	assert_eq!(prepared.params.env["PATH"], "");
	assert_eq!(prepared.params.env["LANG"], "C");
	assert_eq!(prepared.params.timeout_seconds, Some(20));
	assert_eq!(prepared.params.nice, Some(0));
	assert_eq!(prepared.params.cpu_quota_percent, Some(100));
	assert_eq!(prepared.params.memory_max_bytes, Some(2 << 30));
	assert_eq!(
		prepared.params.stdin.as_deref().unwrap().as_bytes(),
		wire(&serde_json::to_value(&prepared.worker).unwrap())
	);
	prepared
		.validate_frozen(
			&subject,
			&entry,
			"hia_read",
			&arguments,
			ContractView::current(),
		)
		.unwrap();
}

#[test]
fn native_lookup_and_selected_process_use_one_original_owner_key() {
	for tool in ["hia_read", "hia_resource_read"] {
		let (_, _, prepared, arguments) = setup(tool);
		let lookup = ReadWorkerRequest::new(&prepared.profile, tool, &arguments).unwrap();
		assert_eq!(
			lookup.owner_key().unwrap(),
			prepared.params.idempotency_key.clone().unwrap()
		);
		assert_eq!(
			ReadWorkerRequest::lookup_key(tool, &arguments).unwrap(),
			prepared.params.idempotency_key.unwrap()
		);
		assert_eq!(
			canonical(&serde_json::to_value(lookup).unwrap()).unwrap(),
			canonical(&serde_json::to_value(prepared.worker).unwrap()).unwrap()
		);
	}
}

#[test]
fn native_lookup_keeps_original_owner_across_new_profile_selection() {
	for tool in ["hia_read", "hia_resource_read"] {
		let (subject, _, prepared, arguments) = setup(tool);
		let key = ReadWorkerRequest::lookup_key(tool, &arguments).unwrap();
		let mut changed = prepared.profile.clone();
		changed.selection.subject.path.push_str(".replacement");
		changed.selection.ledger.path.push_str(".replacement");
		changed.identity.worker_sha256 = "e".repeat(64);
		let new_body = ReadWorkerRequest::new(&changed, tool, &arguments).unwrap();
		assert_ne!(new_body.request_sha256, prepared.worker.request_sha256);
		assert_eq!(new_body.owner_key().unwrap(), key);
		assert_eq!(prepared.worker.owner_key().unwrap(), key);
		assert!(PreparedNativeRead::prepare(&subject, &changed, tool, &arguments).is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn native_retained_lookup_does_not_admit_a_new_current_request() {
	let (_, _, prepared, mut arguments) = setup("hia_read");
	arguments["catalog_sha256"] =
		json!("b23e18a151e61b96a8cadda054bdf3eeadf8e7df6d81bedd23f0ae3197825bee");
	assert!(ReadWorkerRequest::lookup_key("hia_read", &arguments).is_ok());
	assert!(ReadWorkerRequest::new(&prepared.profile, "hia_read", &arguments).is_err());
	arguments["catalog_sha256"] = json!("0".repeat(64));
	assert!(ReadWorkerRequest::lookup_key("hia_read", &arguments).is_err());
}

#[test]
fn native_lookup_binds_the_complete_logical_body_and_closed_schema() {
	let (_, _, _, arguments) = setup("hia_read");
	let original = ReadWorkerRequest::lookup_key("hia_read", &arguments).unwrap();
	for (field, value) in [
		("cursor", json!("next-original-page")),
		("max_bytes", json!(1024)),
	] {
		let mut changed = arguments.clone();
		changed[field] = value;
		assert_ne!(
			ReadWorkerRequest::lookup_key("hia_read", &changed).unwrap(),
			original
		);
	}
	let mut changed = arguments.clone();
	changed["artifact"]["sha256"] = json!("e".repeat(64));
	assert_ne!(
		ReadWorkerRequest::lookup_key("hia_read", &changed).unwrap(),
		original
	);
	changed = arguments;
	changed["request_key"] = json!("caller-selected-alias");
	assert!(ReadWorkerRequest::lookup_key("hia_read", &changed).is_err());
}

#[test]
fn native_request_rejects_other_tools_and_wrong_current_catalog() {
	let (subject, _, prepared, mut arguments) = setup("hia_read");
	for tool in [
		"hia_describe",
		"hia_artifact",
		"hia_candidate",
		"hia_emit",
		"process_start",
	] {
		assert!(
			PreparedNativeRead::prepare(&subject, &prepared.profile, tool, &arguments).is_err(),
			"{tool}"
		);
	}
	arguments["catalog_sha256"] = json!("0".repeat(64));
	assert!(
		PreparedNativeRead::prepare(&subject, &prepared.profile, "hia_read", &arguments).is_err()
	);
}

#[test]
fn native_retained_request_refuses_changed_process_fields_and_exact_raw_input() {
	let (subject, entry, prepared, arguments) = setup("hia_read");
	let base = serde_json::to_value(&prepared).unwrap();
	for (field, change) in [
		("executable", json!("/usr/bin/python3")),
		("args", json!(["-I", "-S", "old_worker.py"])),
		("cwd", json!("/tmp")),
		("timeout_seconds", json!(21)),
		("nice", Value::Null),
		("cpu_quota_percent", json!(200)),
		("memory_max_bytes", json!(4u64 << 30)),
		(
			"env",
			json!({"PATH":"/usr/bin","LANG":"C","LC_ALL":"C","TZ":"UTC"}),
		),
		("idempotency_key", json!("hia-agent-other")),
		(
			"stdin",
			json!(prepared.params.stdin.as_deref().unwrap().trim_end()),
		),
	] {
		let mut changed = base.clone();
		changed["params"][field] = change;
		let changed: PreparedNativeRead = serde_json::from_value(changed).unwrap();
		assert!(
			changed
				.validate_frozen(
					&subject,
					&entry,
					"hia_read",
					&arguments,
					ContractView::current()
				)
				.is_err(),
			"{field}"
		);
	}
}

#[test]
fn native_request_body_and_entry_cannot_be_rebound_by_only_rehashing() {
	let (subject, mut entry, mut prepared, arguments) = setup("hia_read");
	prepared.worker.arguments["max_bytes"] = json!(1024);
	prepared.worker.request_sha256 =
		hia_contract::sha256(&canonical(&worker_body(&prepared.worker)).unwrap());
	assert!(prepared
		.validate_frozen(
			&subject,
			&entry,
			"hia_read",
			&arguments,
			ContractView::current()
		)
		.is_err());
	let (_, _, prepared, arguments) = setup("hia_read");
	entry.argv[4] = "2".repeat(64);
	assert!(prepared
		.validate_frozen(
			&subject,
			&entry,
			"hia_read",
			&arguments,
			ContractView::current()
		)
		.is_err());
}

#[test]
fn native_read_report_binds_all_original_domains_and_original_artifact() {
	let (_, _, prepared, _) = setup("hia_read");
	let good = report(&prepared);
	assert_eq!(
		prepared
			.validate_report(ContractView::current(), &wire(&good), 0)
			.unwrap(),
		good["response"]
	);
	for field in [
		"request_sha256",
		"profile_sha256",
		"catalog_sha256",
		"worker_sha256",
		"backend_sha256",
		"native_helpers_sha256",
	] {
		let mut changed = good.clone();
		changed[field] = json!("0".repeat(64));
		assert!(
			prepared
				.validate_report(ContractView::current(), &wire(&changed), 0)
				.is_err(),
			"{field}"
		);
	}
	for field in ["id", "uri", "sha256"] {
		let mut changed = good.clone();
		changed["response"]["result"]["artifact"][field] = match field {
			"uri" => json!("hia://artifacts/other"),
			"sha256" => json!("3".repeat(64)),
			_ => json!("other"),
		};
		assert!(
			prepared
				.validate_report(ContractView::current(), &wire(&changed), 0)
				.is_err(),
			"{field}"
		);
	}
}

#[test]
fn native_resource_read_retains_uri_binding_and_same_closed_report() {
	let (subject, entry, prepared, arguments) = setup("hia_resource_read");
	prepared
		.validate_frozen(
			&subject,
			&entry,
			"hia_resource_read",
			&arguments,
			ContractView::current(),
		)
		.unwrap();
	let mut value = report(&prepared);
	prepared
		.validate_report(ContractView::current(), &wire(&value), 0)
		.unwrap();
	value["response"]["result"]["artifact"]["uri"] = json!("hia://artifacts/other");
	assert!(prepared
		.validate_report(ContractView::current(), &wire(&value), 0)
		.is_err());
}

#[test]
fn native_terminal_requires_complete_exit_exact_canonical_record_and_bounded_output() {
	let (_, _, prepared, _) = setup("hia_read");
	let good = report(&prepared);
	assert!(prepared
		.validate_report(ContractView::current(), &wire(&good), 4)
		.is_err());
	for (field, change) in [
		("complete", json!(false)),
		("tool", json!("hia_describe")),
		("extra", json!(true)),
	] {
		let mut value = good.clone();
		value[field] = change;
		assert!(
			prepared
				.validate_report(ContractView::current(), &wire(&value), 0)
				.is_err(),
			"{field}"
		);
	}
	let mut duplicate = wire(&good);
	duplicate.extend(wire(&good));
	for bytes in [
		canonical(&good).unwrap(),
		serde_json::to_vec_pretty(&good).unwrap(),
		duplicate,
		Vec::new(),
		vec![b' '; hia_contract::MAX_WORKER_BYTES + 1],
	] {
		assert!(prepared
			.validate_report(ContractView::current(), &bytes, 0)
			.is_err());
	}
}

#[test]
fn native_domain_rejection_is_validated_without_claiming_completion_or_retry() {
	let (_, _, prepared, _) = setup("hia_read");
	let mut value = report(&prepared);
	value["response"] = json!({"contract_version":"hepta.hia.agent-native.v1","request_id":"r-original",
		"status":"rejected","error":{"code":"artifact_missing","phase":"read","message":"missing",
			"retry_action":"stop","details_artifact":null}});
	let rejected = prepared
		.validate_report(ContractView::current(), &wire(&value), 0)
		.unwrap();
	assert_eq!(rejected["status"], "rejected");
	for status in ["accepted", "unknown"] {
		value["response"]["status"] = json!(status);
		assert!(prepared
			.validate_report(ContractView::current(), &wire(&value), 0)
			.is_err());
	}
}
