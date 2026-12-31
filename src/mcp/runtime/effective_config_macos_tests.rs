// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Selected source availability does not attest installed or native execution.
use super::*;
use serde_json::{json, Value};

fn config(mac: bool) -> RuntimeConfig {
	let mut profile = json!({"host":"worker","python_executable":"/usr/bin/python3",
		"working_directory":"/srv/hepta","state_root":"/srv/hia-state","artifact_roots":["/srv/inputs"],
		"worker_sha256":"a".repeat(64),"backend_sha256":"b".repeat(64),
		"catalog_sha256":crate::mcp::hia_contract::catalog_sha256(),
		"timeout_seconds":120,"memory_max_bytes":1073741824_u64});
	if mac {
		profile["execution_mode"] = json!("macos-arm64-scalar-executable");
		profile["macos_clang"] = json!("/usr/bin/clang");
		profile["macos_sdk"] = json!("/Library/Developer/SDKs/MacOSX.sdk");
		profile["catalog_sha256"] =
			json!(crate::mcp::hia_contract::ContractView::macos_scalar().sha256());
	}
	let config: RuntimeConfig =
		serde_json::from_value(json!({"state_dir":"/controller/state","hosts":{"worker":{
		"ssh_target":"configured-worker","remote_state_dir":"/srv/jobs",
		"platform":if mac {"macos"} else {"linux"},"execution_mode":"operator",
		"allow_execute":true,"allow_write":true,"allow_detached_fallback":mac,"allow_job_network":true,
		"allowed_read_path_prefixes":["/srv","/usr/bin","/Library/Developer"],
		"allowed_write_path_prefixes":["/srv/hia-state"],"allowed_cwd_prefixes":[]
	}},"hia_worker":profile}))
		.unwrap();
	config.validate().expect("valid complete operator fixture");
	config
}
#[test]
fn omitted_mode_keeps_existing_module_summary_shape() {
	let config = config(false);
	let summary: Value =
		serde_json::from_str(&render_effective_config(Ok(&config)).unwrap()).unwrap();
	let worker = &summary["hia_worker"];
	assert_eq!(
		worker["registered_contract"],
		json!(if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
			"c703-native-v1"
		} else {
			"default"
		})
	);
	assert!(worker.get("ordinary_execution").is_none());
	assert_eq!(
		worker["module_profiles"],
		serde_json::to_value(SelfhostModuleProfile::source_capabilities()).unwrap()
	);
	assert_eq!(worker["worker_probe_performed"], false);
	assert_eq!(worker["installed_identity_verified"], false);
}
#[cfg(not(hia_c703_native_contract))]
#[test]
fn mac_summary_has_four_selected_tools_and_no_linux_or_execution_claim() {
	let config = config(true);
	let text = render_effective_config(Ok(&config)).unwrap();
	let summary: Value = serde_json::from_str(&text).unwrap();
	let worker = &summary["hia_worker"];
	assert_eq!(
		worker["registered_contract"],
		"macos-arm64-scalar-executable"
	);
	assert!(worker.get("module_profiles").is_none());
	assert_eq!(
		worker["ordinary_execution"],
		json!({
		"execution_mode":"macos-arm64-scalar-executable",
		"tools":["hia_describe","hia_artifact","hia_read","hia_scalar_slot"],
		"source_availability_only":true,"linux_cgroup_limits":false,
		"detached_descendant_containment":false,"native_execution_qualified":false})
	);
	assert_eq!(worker["worker_probe_performed"], false);
	assert_eq!(worker["installed_identity_verified"], false);
	for private in [
		"/usr/bin/clang",
		"/srv/hepta",
		"/srv/hia-state",
		"/Library/Developer/SDKs/MacOSX.sdk",
		"configured-worker",
	] {
		assert!(!text.contains(private), "{private}");
	}
}
