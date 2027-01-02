// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Match each compile-time selector to the cfg that actually selects its code.

fn selected_native(name: &str, value: Option<&str>, native: &str) -> bool {
	match value {
		None | Some("reference") => false,
		Some(value) if value == native => true,
		other => panic!("unsupported compile-time {name}: {other:?}"),
	}
}

fn assert_native_target(selected: bool) {
	if selected {
		let target = (
			cfg!(target_os = "linux"),
			cfg!(target_arch = "x86_64"),
			usize::BITS,
		);
		assert_eq!(
			target,
			(true, true, 64),
			"selected native storage requires Linux x86_64 LP64"
		);
	}
}

#[test]
fn archive_selector_matches_compiled_cfg() {
	let selected = selected_native(
		"HEPTA_HIA_ARCHIVE_CODEC_PROFILE",
		option_env!("HEPTA_HIA_ARCHIVE_CODEC_PROFILE"),
		"native-har1-v1",
	);
	assert_eq!(
		cfg!(hia_archive_codec_native),
		selected,
		"archive cfg differs from compile-time selection"
	);
	assert_native_target(selected);
}

#[test]
fn audit_selector_matches_compiled_cfg() {
	let selected = selected_native(
		"HEPTA_HIA_AUDIT_CODEC_PROFILE",
		option_env!("HEPTA_HIA_AUDIT_CODEC_PROFILE"),
		"native-record-json-v1",
	);
	assert_eq!(
		cfg!(hia_audit_codec_native),
		selected,
		"audit cfg differs from compile-time selection"
	);
	assert_native_target(selected);
}

#[test]
fn history_selector_matches_compiled_cfg() {
	let selected = selected_native(
		"HEPTA_HIA_REQUEST_HISTORY_PROFILE",
		option_env!("HEPTA_HIA_REQUEST_HISTORY_PROFILE"),
		"native-history-v1",
	);
	assert_eq!(
		cfg!(hia_request_history_native),
		selected,
		"history cfg differs from compile-time selection"
	);
	assert_native_target(selected);
}

#[test]
fn pending_selector_matches_both_compiled_versions() {
	let expected = match option_env!("HEPTA_HIA_PENDING_VIEW_PROFILE") {
		None | Some("reference") => (false, false),
		Some("native-pending-v1") => (true, false),
		Some("native-pending-v2") => (false, true),
		other => panic!("unsupported compile-time HEPTA_HIA_PENDING_VIEW_PROFILE: {other:?}"),
	};
	assert_eq!(
		(
			cfg!(hia_pending_view_native),
			cfg!(hia_pending_view_native_v2)
		),
		expected,
		"pending cfg pair differs from compile-time selection"
	);
	assert_native_target(expected.0 || expected.1);
}

#[test]
fn build_contract_selector_matches_compiled_cfg() {
	let selected = match option_env!("HEPTA_HIA_BUILD_CONTRACT_PROFILE") {
		None | Some("default") => false,
		Some("c703-native-v1") => true,
		other => panic!("unsupported compile-time HEPTA_HIA_BUILD_CONTRACT_PROFILE: {other:?}"),
	};
	assert_eq!(
		cfg!(hia_c703_native_contract),
		selected,
		"catalog cfg differs from compile-time selection"
	);
}

#[test]
fn declared_ci_lane_requires_all_five_compile_time_selectors() {
	let Some(lane) = option_env!("HIA_NATIVE_STORAGE_PROFILE") else {
		// Existing reference and other candidate workflows keep their defaults.
		return;
	};
	let expected = match lane {
		"archive-har1-v1" => [
			"native-har1-v1",
			"reference",
			"reference",
			"reference",
			"default",
		],
		"audit-record-json-v1" => [
			"reference",
			"native-record-json-v1",
			"reference",
			"reference",
			"default",
		],
		"request-history-v1" => [
			"reference",
			"reference",
			"native-history-v1",
			"reference",
			"default",
		],
		"storage-and-pending-v2" => [
			"native-har1-v1",
			"native-record-json-v1",
			"native-history-v1",
			"native-pending-v2",
			"default",
		],
		other => panic!("unsupported compile-time native storage CI lane: {other:?}"),
	};
	let actual = [
		option_env!("HEPTA_HIA_ARCHIVE_CODEC_PROFILE"),
		option_env!("HEPTA_HIA_AUDIT_CODEC_PROFILE"),
		option_env!("HEPTA_HIA_REQUEST_HISTORY_PROFILE"),
		option_env!("HEPTA_HIA_PENDING_VIEW_PROFILE"),
		option_env!("HEPTA_HIA_BUILD_CONTRACT_PROFILE"),
	];
	assert_eq!(
		actual,
		expected.map(Some),
		"CI lane requires every exact compile-time selector"
	);
}
