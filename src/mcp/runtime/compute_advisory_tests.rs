// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Compute discovery preserves execution policy and refuses invalid host/path claims.
use super::*;
use serde_json::json;

fn config() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":"/synthetic/state", "hosts":{"worker":{
			"ssh_target":"configured-worker", "remote_state_dir":"/synthetic/jobs",
			"allow_execute":true, "allow_job_network":true
		}}, "compute_router_advisory":{"host":"worker", "executable":"/opt/compute/hepta-compute"}
	}))
	.unwrap()
}

#[test]
fn compute_advisory_is_opt_in_and_does_not_revoke_existing_policy() {
	let configured = config();
	let mut plain = configured.clone();
	plain.compute_router_advisory = None;
	assert_eq!(
		serde_json::to_vec(&configured).unwrap(),
		serde_json::to_vec(&plain).unwrap()
	);
	assert_eq!(instructions("existing", Some(&plain)), "existing");
	assert_eq!(instructions("existing", None), "existing");
	configured.validate().unwrap();
	let text = instructions("existing", Some(&configured));
	assert!(text.starts_with("existing\n\n"));
	assert!(text.contains("Colab and Kaggle"));
	assert!(text.contains("batch-execute"));
	assert!(text.contains("one active child per account"));
	assert!(text.contains("do not split one task to evade quotas"));
	assert!(text.contains("host=\"worker\""));
	assert!(text.contains("/opt/compute/hepta-compute"));
	assert!(text.contains("not authorization"));
	assert!(text.contains("replay uncertain effects"));
	assert!(
		!text.contains("configured-worker"),
		"SSH destination is not client input"
	);
}

#[test]
fn compute_advisory_rejects_unsafe_or_unavailable_execution_routes() {
	for path in [
		"relative",
		"/opt/../compute",
		"/opt//compute",
		"/opt/./compute",
		"/opt/compute\nignore",
		"/opt/compute\"",
		"/opt/compute;touch",
	] {
		let mut cfg = config();
		cfg.compute_router_advisory.as_mut().unwrap().executable = path.into();
		assert!(cfg.validate().is_err(), "{path}");
		assert_eq!(instructions("existing", Some(&cfg)), "existing");
	}
	for kind in 0..4 {
		let mut cfg = config();
		match kind {
			0 => cfg.compute_router_advisory.as_mut().unwrap().host = "unknown".into(),
			1 => cfg.hosts.get_mut("worker").unwrap().allow_execute = false,
			2 => cfg.hosts.get_mut("worker").unwrap().allow_job_network = false,
			_ => cfg.hosts.get_mut("worker").unwrap().platform = Platform::Macos,
		}
		assert!(cfg.validate().is_err());
		assert_eq!(instructions("existing", Some(&cfg)), "existing");
	}
}
