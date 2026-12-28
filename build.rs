// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Select one immutable reviewed HIA contract while compiling the binary.

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_BUILD_CONTRACT_PROFILE");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog.json");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog_c703_native_v1.json");
	println!("cargo:rerun-if-changed=src/mcp/hia_tool_catalog_native_collection_v1.json");
	println!("cargo:rustc-check-cfg=cfg(hia_c703_native_contract)");
	println!("cargo:rustc-check-cfg=cfg(hia_native_collection_contract)");
	match env::var("HEPTA_HIA_BUILD_CONTRACT_PROFILE") {
		Err(env::VarError::NotPresent) => {}
		Ok(value) if value == "default" => {}
		Ok(value) if value == "c703-native-v1" => {
			println!("cargo:rustc-cfg=hia_c703_native_contract");
		}
		Ok(value) if value == "native-collection-v1" => {
			println!("cargo:rustc-cfg=hia_native_collection_contract");
		}
		_ => {
			eprintln!(
				"HEPTA_HIA_BUILD_CONTRACT_PROFILE must be absent, default, c703-native-v1, or native-collection-v1"
			);
			return ExitCode::FAILURE;
		}
	}
	ExitCode::SUCCESS
}
