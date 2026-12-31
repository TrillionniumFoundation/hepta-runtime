// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit physical-success custody contract for the native Read manager lane.

pub(crate) const MANIFEST_SCHEMA: &str = "hepta.hia.worker-terminal-success-native-manifest.v1";
pub(crate) const REQUEST_SCHEMA: &str = "hepta.hia.worker-terminal-success-custody-request.v1";
pub(crate) const PROOF_SCHEMA: &str = "hepta.hia.worker-terminal-success-custody-proof.v1";
pub(crate) const RESULT_SCHEMA: &str = "hepta.hia.worker-terminal-success-custody-result.v1";
pub(crate) const MANAGER_SCOPE: &str = "system-manager-owned-parent-success-sudo-n-v1";
pub(crate) const POLICY_SOURCE_SHA256: &str =
	include_str!("hia_native_read_success_policy.source.sha256");
pub(crate) const POLICY_IMAGE_SHA256: &str =
	include_str!("hia_native_read_success_policy.image.sha256");
pub(crate) const START_SHA256: &str =
	"befcd7774b5a8d8fcb6e930f950a617451cf88c6bf8d60507a4426b533ac78e8";

pub(crate) fn source_bundle() -> serde_json::Value {
	serde_json::json!({
		"protocol":include_str!("hia_native_read_success_protocol.py"),
		"native":include_str!("hia_native_read_success_policy.py"),
		"capture":include_str!("hia_native_read_release_ledger_transport.py"),
		"terminal":include_str!("hia_native_read_release_terminal.py"),
		"directory":super::jobs::PRIVATE_DIRECTORY_CODE,
		"custody":include_str!("hia_native_read_success_custody.py"),
		"manager":include_str!("hia_native_read_success_manager.py"),
	})
}
