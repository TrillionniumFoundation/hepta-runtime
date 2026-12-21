// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Select one immutable reviewed HIA contract while compiling the binary.

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_BUILD_CONTRACT_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog.json");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog_retained_6b6800_v1.json");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog_c703_native_v1.json");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog_weight_owned_v1.json");
	println!("cargo:rustc-check-cfg=cfg(hia_c703_native_contract)");
	println!("cargo:rustc-check-cfg=cfg(hia_weight_owned_contract)");
	match env::var("HEPTA_HIA_BUILD_CONTRACT_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "default" => {}
		Ok(value) if value == "c703-native-v1" => {
			println!("cargo:rustc-cfg=hia_c703_native_contract");
		}
		Ok(value) if value == "weight-owned-v1" => {
			println!("cargo:rustc-cfg=hia_weight_owned_contract");
		}
		_ => {
			eprintln!(
				"HEPTA_HIA_BUILD_CONTRACT_PROFILE must be absent, default, c703-native-v1, or weight-owned-v1"
			);
			return ExitCode::FAILURE;
		}
	}
	ExitCode::SUCCESS
}
