// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Select one immutable reviewed HIA contract while compiling the binary.

use std::env;
use std::process::ExitCode;

#[path = "src/mcp/runtime/fixtures/hia_process_list_page_v1/build.rs"]
mod inventory_page_build;

fn main() -> ExitCode {
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_USAGE_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_usage_projection_v1_x86_64.bin");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_usage_native_pins.rs");
	println!("cargo:rerun-if-changed=hia/native/request_usage_projection_v1.hepta");
	println!("cargo:rerun-if-changed=src/mcp/runtime/fixtures/hia_request_usage_projection_v1/request_usage_projection_v1.hepta");
	println!("cargo:rustc-check-cfg=cfg(hia_usage_projection_native)");
	match env::var("HEPTA_HIA_USAGE_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "reference" => {}
		Ok(value)
			if value == "native-usage-v1"
				&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
				&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
				&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") =>
		{
			println!("cargo:rustc-cfg=hia_usage_projection_native");
		}
		_ => {
			eprintln!("HEPTA_HIA_USAGE_PROFILE must be absent, reference, or native-usage-v1 on Linux x86_64");
			return ExitCode::FAILURE;
		}
	}
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_REQUEST_HISTORY_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_history_page_v1_x86_64.bin");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_history_native_pins.rs");
	println!("cargo:rerun-if-changed=hia/native/request_history_page_v1.hepta");
	println!("cargo:rerun-if-changed=src/mcp/runtime/fixtures/hia_request_history_page_v1/request_history_page_v1.hepta");
	println!("cargo:rustc-check-cfg=cfg(hia_request_history_native)");
	println!("cargo:rustc-check-cfg=cfg(hia_request_history_native_v2)");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_history_page_v2_x86_64.bin");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_history_native_v2_pins.rs");
	println!("cargo:rerun-if-changed=hia/native/request_history_page_v2.hepta");
	println!("cargo:rerun-if-changed=src/mcp/runtime/fixtures/hia_request_history_page_v2/request_history_page_v2.hepta");
	match env::var("HEPTA_HIA_REQUEST_HISTORY_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "reference" => {}
		Ok(value)
			if matches!(value.as_str(), "native-history-v1" | "native-history-v2")
				&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
				&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
				&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") =>
		{
			println!("cargo:rustc-cfg=hia_request_history_native");
			if value == "native-history-v2" {
				println!("cargo:rustc-cfg=hia_request_history_native_v2");
			}
		}
		_ => {
			eprintln!(
				"HEPTA_HIA_REQUEST_HISTORY_PROFILE must be absent, reference, native-history-v1, or native-history-v2 on Linux x86_64"
			);
			return ExitCode::FAILURE;
		}
	}
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_AUDIT_CODEC_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_audit_record_json_v1_x86_64.bin");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_audit_native_codec_pins.rs");
	println!("cargo:rerun-if-changed=hia/native/request_audit_record_json_v1.hepta");
	println!("cargo:rustc-check-cfg=cfg(hia_audit_codec_native)");
	match env::var("HEPTA_HIA_AUDIT_CODEC_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "reference" => {}
		Ok(value)
			if value == "native-record-json-v1"
				&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
				&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
				&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") =>
		{
			println!("cargo:rustc-cfg=hia_audit_codec_native");
		}
		_ => {
			eprintln!(
				"HEPTA_HIA_AUDIT_CODEC_PROFILE must be absent, reference, or native-record-json-v1 on Linux x86_64"
			);
			return ExitCode::FAILURE;
		}
	}
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_ARCHIVE_CODEC_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_archive_har1_v1_x86_64.bin");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_archive_native_codec_pins.rs");
	println!("cargo:rerun-if-changed=hia/native/request_archive_har1_v1.hepta");
	println!("cargo:rustc-check-cfg=cfg(hia_archive_codec_native)");
	match env::var("HEPTA_HIA_ARCHIVE_CODEC_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "reference" => {}
		Ok(value)
			if value == "native-har1-v1"
				&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
				&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
				&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") =>
		{
			println!("cargo:rustc-cfg=hia_archive_codec_native");
		}
		_ => {
			eprintln!(
				"HEPTA_HIA_ARCHIVE_CODEC_PROFILE must be absent, reference, or native-har1-v1 on Linux x86_64"
			);
			return ExitCode::FAILURE;
		}
	}
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_PENDING_VIEW_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_pending_transition_x86_64.bin");
	println!("cargo:rustc-check-cfg=cfg(hia_pending_view_native)");
	println!("cargo:rustc-check-cfg=cfg(hia_pending_view_native_v2)");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_pending_transition_v2_x86_64.bin");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_pending_native_v2_pins.rs");
	match env::var("HEPTA_HIA_PENDING_VIEW_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "reference" => {}
		Ok(value)
			if value == "native-pending-v1"
				&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
				&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
				&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") =>
		{
			println!("cargo:rustc-cfg=hia_pending_view_native");
		}
		Ok(value)
			if value == "native-pending-v2"
				&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
				&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
				&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") =>
		{
			println!("cargo:rustc-cfg=hia_pending_view_native_v2");
		}
		_ => {
			eprintln!(
				"HEPTA_HIA_PENDING_VIEW_PROFILE must be absent, reference, native-pending-v1, or native-pending-v2 on Linux x86_64"
			);
			return ExitCode::FAILURE;
		}
	}
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_BUILD_CONTRACT_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog.json");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog_retained_b23_v1.json");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog_c703_native_v1.json");
	println!("cargo:rustc-check-cfg=cfg(hia_c703_native_contract)");
	match env::var("HEPTA_HIA_BUILD_CONTRACT_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "default" => {}
		Ok(value) if value == "c703-native-v1" => {
			println!("cargo:rustc-cfg=hia_c703_native_contract");
		}
		_ => {
			eprintln!(
				"HEPTA_HIA_BUILD_CONTRACT_PROFILE must be absent, default, or c703-native-v1"
			);
			return ExitCode::FAILURE;
		}
	}
	if let Err(error) = inventory_page_build::select() {
		eprintln!("{error}");
		return ExitCode::FAILURE;
	}
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_REQUEST_RESULT_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_result_page_v1_x86_64.bin");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_result_native_pins.rs");
	println!("cargo:rerun-if-changed=hia/native/request_result_page_v1.hepta");
	println!("cargo:rerun-if-changed=src/mcp/runtime/fixtures/hia_request_result_page_v1/request_result_page_v1.hepta");
	println!("cargo:rustc-check-cfg=cfg(hia_request_result_native)");
	match env::var("HEPTA_HIA_REQUEST_RESULT_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "reference" => {}
		Ok(value)
			if value == "native-result-v1"
				&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
				&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
				&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") =>
		{
			println!("cargo:rustc-cfg=hia_request_result_native");
		}
		_ => {
			eprintln!("HEPTA_HIA_REQUEST_RESULT_PROFILE must be absent, reference, or native-result-v1 on Linux x86_64");
			return ExitCode::FAILURE;
		}
	}
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_REQUEST_STATUS_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_status_projection_v1_x86_64.bin");
	println!("cargo:rerun-if-changed=src/mcp/runtime/request_status_native_pins.rs");
	println!("cargo:rerun-if-changed=hia/native/request_status_projection_v1.hepta");
	println!("cargo:rerun-if-changed=src/mcp/runtime/fixtures/hia_request_status_projection_v1/request_status_projection_v1.hepta");
	println!("cargo:rustc-check-cfg=cfg(hia_request_status_native)");
	match env::var("HEPTA_HIA_REQUEST_STATUS_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "reference" => {}
		Ok(value)
			if value == "native-status-v1"
				&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
				&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
				&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") =>
		{
			println!("cargo:rustc-cfg=hia_request_status_native");
		}
		_ => {
			eprintln!("HEPTA_HIA_REQUEST_STATUS_PROFILE must be absent, reference, or native-status-v1 on Linux x86_64");
			return ExitCode::FAILURE;
		}
	}
	ExitCode::SUCCESS
}
