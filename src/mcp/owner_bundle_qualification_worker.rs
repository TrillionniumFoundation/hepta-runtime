// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Source-binding adapter for the pure owner qualification harness.
use hepta_weight_program_native::json;
use serde_json::{json as value, Value};
pub(super) fn core_binding_sha() -> String {
	json::sha(include_bytes!(
		"../../crates/weight-program-native/SOURCE_BINDING.json"
	))
}

pub(super) fn source_bindings() -> Value {
	value!({
		"schema": "hepta.weight.native-program-named-source-bindings.v1",
		"reviewed_runtime_base": "29cdbf98de14c7a20503006b6f1bf0a289381374",
		"complete_execution_closure": false,
		"files": {
			"src/mcp/weight_program_worker.rs": json::sha(include_bytes!("weight_program_worker.rs")),
			"src/mcp/weight_program.rs": json::sha(include_bytes!("weight_program.rs")),
			"src/mcp/weight_program_store.rs": json::sha(include_bytes!("weight_program_store.rs")),
			"src/mcp/weight_program_gpi.rs": json::sha(include_bytes!("weight_program_gpi.rs")),
			"src/mcp/weight_program_bump_floor.rs": json::sha(include_bytes!("weight_program_bump_floor.rs")),
			"src/mcp/weight_program_composed.rs": json::sha(include_bytes!("weight_program_composed.rs")),
			"src/mcp/weight_program_strict.rs": json::sha(include_bytes!("weight_program_strict.rs")),
			"src/mcp/weight_program_strict_clearance.rs": json::sha(include_bytes!("weight_program_strict_clearance.rs")),
			"src/mcp/weight_program_bundle.rs": json::sha(include_bytes!("weight_program_bundle.rs")),
			"src/mcp/weight_program_bundle_rows.rs": json::sha(include_bytes!("weight_program_bundle_rows.rs")),
			"src/mcp/weight_program_bundle_candidate.rs": json::sha(include_bytes!("weight_program_bundle_candidate.rs")),
			"src/mcp/rea_worker_transport.rs": json::sha(include_bytes!("rea_worker_transport.rs")),
			"src/mcp/rea_seccomp.rs": json::sha(include_bytes!("rea_seccomp.rs")),
			"src/main.rs": json::sha(include_bytes!("../main.rs")),
			"src/cli.rs": json::sha(include_bytes!("../cli.rs")),
			"Cargo.toml": json::sha(include_bytes!("../../Cargo.toml")),
			"Cargo.lock": json::sha(include_bytes!("../../Cargo.lock")),
			"crates/weight-program-native/SOURCE_BINDING.json": core_binding_sha(),
		}
	})
}
