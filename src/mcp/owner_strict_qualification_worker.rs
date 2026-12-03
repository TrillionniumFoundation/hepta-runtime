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
