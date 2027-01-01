// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Frozen HIA tool schemas and bounded validation at both process boundaries.
//!
//! The admitted catalog uses a deliberately small JSON Schema vocabulary. An
//! unknown keyword is a build-time contract error, never an ignored constraint.
//! Input is checked before a job is admitted; output is checked before a worker
//! report can become an MCP result. This is not a HIA semantic verifier.

use anyhow::{bail, Context, Result};
use regex::Regex;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

#[cfg(not(hia_c703_native_contract))]
pub(super) const CATALOG_BYTES: &[u8] = include_bytes!("hia_tool_catalog.json");
#[cfg(hia_c703_native_contract)]
pub(super) const CATALOG_BYTES: &[u8] = include_bytes!("hia_tool_catalog_c703_native_v1.json");
pub(super) const C703_CONTRACT_SELECTED: bool = cfg!(hia_c703_native_contract);
pub(super) const CONTRACT_VERSION: &str = "hepta.hia.agent-native.v1";
pub(super) const MAX_WORKER_BYTES: usize = 512 * 1024;
pub(super) const MODULE_SELFHOST_OBJECT_PROFILE: &str = "hepta.hia.agent.module-selfhost-object.v1";
const LEGACY_TOOLS: &[&str] = &[
	"hia_describe",
	"hia_artifact",
	"hia_read",
	"hia_context",
	"hia_inspect",
	"hia_candidate",
	"hia_verify",
	"hia_emit",
	"hia_evaluate",
	"hia_adopt",
	"hia_rollback",
];
#[cfg(hia_c703_native_contract)]
pub(super) const TOOLS: &[&str] = LEGACY_TOOLS;
#[cfg(not(hia_c703_native_contract))]
pub(super) const TOOLS: &[&str] = &[
	"hia_describe",
	"hia_artifact",
	"hia_read",
	"hia_context",
	"hia_inspect",
	"hia_candidate",
	"hia_verify",
	"hia_emit",
	"hia_evaluate",
	"hia_adopt",
	"hia_rollback",
	"hia_slot_status",
];

pub(super) const MACOS_SCALAR_TOOLS: &[&str] = &[
	"hia_describe",
	"hia_artifact",
	"hia_read",
	"hia_scalar_slot",
];
const MACOS_SCALAR_CATALOG_BYTES: &[u8] =
	include_bytes!("hia_tool_catalog_macos_arm64_scalar_v1.json");

pub(super) const LINUX_OWNED_TOOLS: &[&str] = &[
	"hia_describe",
	"hia_artifact",
	"hia_read",
	"hia_context",
	"hia_inspect",
	"hia_candidate",
	"hia_verify",
	"hia_emit",
	"hia_evaluate",
	"hia_adopt",
	"hia_rollback",
	"hia_slot_status",
	"hia_owned_slot",
	"hia_owned_observe",
];
const LINUX_OWNED_CATALOG_BYTES: &[u8] = include_bytes!("hia_tool_catalog_linux_owned_v1.json");

pub(super) fn linux_owned_declaration() -> &'static Value {
	static SOURCE: OnceLock<Value> = OnceLock::new();
	&SOURCE.get_or_init(|| {
		serde_json::from_slice(LINUX_OWNED_CATALOG_BYTES)
			.expect("embedded ordinary Linux owned catalog JSON")
	})["execution_declaration"]
}

pub(super) fn registered_tool(name: &str) -> bool {
	TOOLS.contains(&name) || MACOS_SCALAR_TOOLS.contains(&name) || LINUX_OWNED_TOOLS.contains(&name)
}

pub(super) fn macos_scalar_declaration() -> &'static Value {
	static SOURCE: OnceLock<Value> = OnceLock::new();
	&SOURCE.get_or_init(|| {
		serde_json::from_slice(MACOS_SCALAR_CATALOG_BYTES)
			.expect("embedded ordinary Mac catalog JSON")
	})["execution_declaration"]
}

struct ToolSchemas {
	description: String,
	annotations: Value,
	input: Arc<JsonObject>,
	output: Arc<JsonObject>,
}

struct Catalog {
	tools: BTreeMap<String, ToolSchemas>,
	patterns: BTreeMap<String, Regex>,
}

fn parse_catalog(bytes: &[u8]) -> Catalog {
	parse_catalog_with_tools(bytes, TOOLS)
}

fn parse_catalog_with_tools(bytes: &[u8], expected_tools: &[&str]) -> Catalog {
	let source: Value = serde_json::from_slice(bytes).expect("embedded HIA catalog JSON");
	let mut patterns = BTreeMap::new();
	let mut tools = BTreeMap::new();
	for tool in source["tools"].as_array().expect("embedded HIA tool array") {
		let name = tool["name"].as_str().expect("embedded HIA tool name");
		assert!(
			expected_tools.contains(&name),
			"unregistered embedded HIA tool"
		);
		for kind in ["inputSchema", "outputSchema"] {
			validate_vocabulary(&tool[kind], &mut patterns)
				.expect("unsupported embedded HIA schema vocabulary");
		}
		let schemas = ToolSchemas {
			annotations: tool["annotations"].clone(),
			description: tool["description"]
				.as_str()
				.expect("HIA tool description")
				.to_owned(),
			input: Arc::new(
				tool["inputSchema"]
					.as_object()
					.expect("HIA input object")
					.clone(),
			),
			output: Arc::new(
				tool["outputSchema"]
					.as_object()
					.expect("HIA output object")
					.clone(),
			),
		};
		assert!(
			tools.insert(name.to_owned(), schemas).is_none(),
			"duplicate HIA tool"
		);
	}
	assert_eq!(
		tools.len(),
		expected_tools.len(),
		"incomplete embedded HIA catalog"
	);
	Catalog { tools, patterns }
}

fn catalog_declares_module_selfhost(catalog: &Catalog) -> bool {
	["hia_verify", "hia_emit"].iter().all(|name| {
		catalog.tools.get(*name).is_some_and(|tool| {
			tool.output
				.get("properties")
				.and_then(|properties| properties.get("result"))
				.and_then(|result| result.get("properties"))
				.and_then(|properties| properties.get("module_selfhost_profile"))
				.and_then(|profile| profile.get("const"))
				.and_then(Value::as_str)
				== Some(MODULE_SELFHOST_OBJECT_PROFILE)
		})
	})
}

fn catalog() -> &'static Catalog {
	static CATALOG: OnceLock<Catalog> = OnceLock::new();
	CATALOG.get_or_init(|| parse_catalog(CATALOG_BYTES))
}

pub(super) const RETAINED_61325_SHA256: &str =
	"61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_61325_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_61325_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_EF881_SHA256: &str =
	"ef8811bbcdc763c7cd8729a4429c624db92b1c04c045281fbd7955e35f76c55c";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_EF881_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_ef881_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_ECBA_SHA256: &str =
	"ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_ECBA_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_ecba_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_967184_SHA256: &str =
	"96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_967184_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_967184_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_4A5_SHA256: &str =
	"4a5af01c70c6b7ff4161b9c359698aa60c591b4f34b0904aaffcd9528c398abf";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_4A5_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_4a5_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_EBE_SHA256: &str =
	"ebe67b7bc4c853efd66c2e33a22a927ffd84b0779bc5d80fee450500fd82d106";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_EBE_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_ebe_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_6B68_SHA256: &str =
	"6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_6B68_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_6b68_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_28673_SHA256: &str =
	"28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_28673_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_28673_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_82F8_SHA256: &str =
	"82f8aeec4f6e9a6ad0362f73bbd6db9605ada4a9bb3804c9d9780ab4110f2957";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_82F8_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_82f8_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_E2F_SHA256: &str =
	"e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_E2F_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_e2f_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_B23_SHA256: &str =
	"b23e18a151e61b96a8cadda054bdf3eeadf8e7df6d81bedd23f0ae3197825bee";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_B23_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_b23_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_676_SHA256: &str =
	"6762588b7fc910a444726ec6fe83855372ae4983ab1ddc14f53d67791d91af7b";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_676_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_676_v1.json");

#[cfg(any(test, not(hia_c703_native_contract)))]
pub(super) const RETAINED_12D_SHA256: &str =
	"12d7fa73c34905f52f8cb6b96e9830b2b71cbb19331166510af5d6bd17f650bd";
#[cfg(not(hia_c703_native_contract))]
const RETAINED_12D_BYTES: &[u8] = include_bytes!("hia_tool_catalog_retained_12d_v1.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContractKind {
	Current,
	MacosScalar,
	LinuxOwned,
	#[cfg(not(hia_c703_native_contract))]
	Retained61325,
	#[cfg(not(hia_c703_native_contract))]
	RetainedEf881,
	#[cfg(not(hia_c703_native_contract))]
	RetainedEcba,
	#[cfg(not(hia_c703_native_contract))]
	Retained967184,
	#[cfg(not(hia_c703_native_contract))]
	Retained4a5,
	#[cfg(not(hia_c703_native_contract))]
	RetainedEbe,
	#[cfg(not(hia_c703_native_contract))]
	Retained6b68,
	#[cfg(not(hia_c703_native_contract))]
	Retained28673,
	#[cfg(not(hia_c703_native_contract))]
	Retained82f8,
	#[cfg(not(hia_c703_native_contract))]
	RetainedE2f,
	#[cfg(not(hia_c703_native_contract))]
	RetainedB23,
	#[cfg(not(hia_c703_native_contract))]
	Retained676,
	#[cfg(not(hia_c703_native_contract))]
	Retained12d,
}

/// A closed validation view, never serialized or selected by a public argument.
/// Historical views require a complete retained owner or a separately pinned
/// predecessor profile; observation still requires the original native binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ContractView {
	kind: ContractKind,
}

impl ContractView {
	pub(crate) fn current() -> Self {
		Self {
			kind: ContractKind::Current,
		}
	}

	pub(crate) fn macos_scalar() -> Self {
		Self {
			kind: ContractKind::MacosScalar,
		}
	}

	pub(crate) fn linux_owned() -> Self {
		Self {
			kind: ContractKind::LinuxOwned,
		}
	}

	pub(crate) fn is_linux_owned(self) -> bool {
		self.kind == ContractKind::LinuxOwned
	}

	pub(crate) fn is_macos_scalar(self) -> bool {
		self.kind == ContractKind::MacosScalar
	}

	pub(crate) fn contains_tool(self, name: &str) -> bool {
		self.catalog().tools.contains_key(name)
	}

	/// Apply every selected HIA definition field; the default view is unchanged.
	pub(super) fn project_tool(self, tool: &mut rmcp::model::Tool) -> Result<()> {
		if !self.is_macos_scalar() && !self.is_linux_owned() {
			return Ok(());
		}
		let schema = self
			.catalog()
			.tools
			.get(tool.name.as_ref())
			.context("tool is outside the selected ordinary execution catalog")?;
		tool.title = Some(tool.name.replace('_', " ").to_uppercase());
		tool.description = Some(schema.description.clone().into());
		tool.input_schema = Arc::clone(&schema.input);
		tool.output_schema = Some(Arc::clone(&schema.output));
		tool.annotations = Some(serde_json::from_value(schema.annotations.clone())?);
		Ok(())
	}

	pub(crate) fn for_retained_owner(digest: &str) -> Result<Self> {
		if digest == catalog_sha256() {
			return Ok(Self::current());
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_EF881_SHA256 {
			return Ok(Self {
				kind: ContractKind::RetainedEf881,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_ECBA_SHA256 {
			return Ok(Self {
				kind: ContractKind::RetainedEcba,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_967184_SHA256 {
			return Ok(Self {
				kind: ContractKind::Retained967184,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_4A5_SHA256 {
			return Ok(Self {
				kind: ContractKind::Retained4a5,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_EBE_SHA256 {
			return Ok(Self {
				kind: ContractKind::RetainedEbe,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_6B68_SHA256 {
			return Ok(Self {
				kind: ContractKind::Retained6b68,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_28673_SHA256 {
			return Ok(Self {
				kind: ContractKind::Retained28673,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_82F8_SHA256 {
			return Ok(Self {
				kind: ContractKind::Retained82f8,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_E2F_SHA256 {
			return Ok(Self {
				kind: ContractKind::RetainedE2f,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_B23_SHA256 {
			return Ok(Self {
				kind: ContractKind::RetainedB23,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_676_SHA256 {
			return Ok(Self {
				kind: ContractKind::Retained676,
			});
		}
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_12D_SHA256 {
			return Ok(Self {
				kind: ContractKind::Retained12d,
			});
		}
		bail!("original HIA owner catalogue is not a reviewed observation contract");
	}

	/// The installed eleven-tool predecessor had ordinary native jobs, not
	/// complete release owners. This view is unavailable to FrozenOwner parsing.
	pub(crate) fn for_legacy_observation(digest: &str) -> Result<Self> {
		#[cfg(not(hia_c703_native_contract))]
		if digest == RETAINED_61325_SHA256 {
			return Ok(Self {
				kind: ContractKind::Retained61325,
			});
		}
		let _ = digest;
		bail!("ordinary HIA predecessor is not a reviewed observation contract");
	}

	pub(crate) fn is_current(self) -> bool {
		self.kind == ContractKind::Current
	}

	/// The reviewed ecba and later views already admitted Typed workspaces. Retaining an
	/// owner changes its catalogue identity, not its original capability set.
	pub(crate) fn permits_typed_workspace_profiles(self) -> bool {
		match self.kind {
			ContractKind::Current => true,
			ContractKind::MacosScalar | ContractKind::LinuxOwned => false,
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEcba => true,
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained967184 => true,
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained4a5 => true,
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEbe
			| ContractKind::Retained6b68
			| ContractKind::Retained28673
			| ContractKind::Retained82f8
			| ContractKind::RetainedE2f
			| ContractKind::RetainedB23
			| ContractKind::Retained676
			| ContractKind::Retained12d => true,
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained61325 | ContractKind::RetainedEf881 => false,
		}
	}

	/// The 61325 proof schema predates the checker native-selection field.
	/// Its original reports cannot acquire that later field. Complete release
	/// owners still bind their helper package in the captured profile/envelope.
	pub(crate) fn requires_native_selection_binding(self) -> bool {
		match self.kind {
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained61325 => false,
			_ => true,
		}
	}

	/// Keep capabilities that already belonged to a retained owner's exact schema.
	/// This view cannot admit a new owner or authorize another process execution.
	pub(crate) fn permits_complete_pipeline_profiles(self) -> bool {
		match self.kind {
			ContractKind::Current => !C703_CONTRACT_SELECTED,
			ContractKind::MacosScalar | ContractKind::LinuxOwned => false,
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained4a5
			| ContractKind::RetainedEbe
			| ContractKind::Retained6b68
			| ContractKind::Retained28673
			| ContractKind::Retained82f8
			| ContractKind::RetainedE2f
			| ContractKind::RetainedB23
			| ContractKind::Retained676
			| ContractKind::Retained12d => true,
			#[cfg(not(hia_c703_native_contract))]
			_ => false,
		}
	}

	pub(crate) fn permits_scalar_call_profiles(self) -> bool {
		match self.kind {
			ContractKind::Current => !C703_CONTRACT_SELECTED,
			ContractKind::MacosScalar | ContractKind::LinuxOwned => false,
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEbe
			| ContractKind::Retained6b68
			| ContractKind::Retained28673
			| ContractKind::Retained82f8
			| ContractKind::RetainedE2f
			| ContractKind::RetainedB23
			| ContractKind::Retained676
			| ContractKind::Retained12d => true,
			#[cfg(not(hia_c703_native_contract))]
			_ => false,
		}
	}

	/// The predecessor already admitted v9 module owners. This retained capability
	/// validates their original records; it cannot authorize another admission.
	pub(crate) fn permits_module_profiles(self) -> bool {
		match self.kind {
			ContractKind::Current => !C703_CONTRACT_SELECTED,
			ContractKind::MacosScalar | ContractKind::LinuxOwned => false,
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained82f8 | ContractKind::RetainedE2f | ContractKind::Retained12d => true,
			#[cfg(not(hia_c703_native_contract))]
			_ => false,
		}
	}

	/// This capability belongs only to the actual current official catalog.
	/// An older retained owner cannot acquire it from a newer Runtime binary.
	pub(crate) fn permits_module_selfhost_profiles(self) -> bool {
		self.is_current()
			&& !C703_CONTRACT_SELECTED
			&& catalog_declares_module_selfhost(self.catalog())
	}

	pub(crate) fn sha256(self) -> String {
		match self.kind {
			ContractKind::Current => catalog_sha256(),
			ContractKind::MacosScalar => sha256(MACOS_SCALAR_CATALOG_BYTES),
			ContractKind::LinuxOwned => sha256(LINUX_OWNED_CATALOG_BYTES),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained61325 => RETAINED_61325_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEf881 => RETAINED_EF881_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEcba => RETAINED_ECBA_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained967184 => RETAINED_967184_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained4a5 => RETAINED_4A5_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEbe => RETAINED_EBE_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained6b68 => RETAINED_6B68_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained28673 => RETAINED_28673_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained82f8 => RETAINED_82F8_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedE2f => RETAINED_E2F_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedB23 => RETAINED_B23_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained676 => RETAINED_676_SHA256.to_owned(),
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained12d => RETAINED_12D_SHA256.to_owned(),
		}
	}

	fn catalog(self) -> &'static Catalog {
		match self.kind {
			ContractKind::Current => catalog(),
			ContractKind::LinuxOwned => {
				static LINUX: OnceLock<Catalog> = OnceLock::new();
				LINUX.get_or_init(|| {
					parse_catalog_with_tools(LINUX_OWNED_CATALOG_BYTES, LINUX_OWNED_TOOLS)
				})
			}
			ContractKind::MacosScalar => {
				static MACOS: OnceLock<Catalog> = OnceLock::new();
				MACOS.get_or_init(|| {
					parse_catalog_with_tools(MACOS_SCALAR_CATALOG_BYTES, MACOS_SCALAR_TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained61325 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_61325_BYTES.len(), 226542);
					assert_eq!(sha256(RETAINED_61325_BYTES), RETAINED_61325_SHA256);
					parse_catalog_with_tools(RETAINED_61325_BYTES, LEGACY_TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEf881 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_EF881_BYTES.len(), 254082);
					assert_eq!(sha256(RETAINED_EF881_BYTES), RETAINED_EF881_SHA256);
					parse_catalog_with_tools(RETAINED_EF881_BYTES, LEGACY_TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEcba => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_ECBA_BYTES.len(), 330970);
					assert_eq!(sha256(RETAINED_ECBA_BYTES), RETAINED_ECBA_SHA256);
					parse_catalog_with_tools(RETAINED_ECBA_BYTES, LEGACY_TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained967184 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_967184_BYTES.len(), 349477);
					assert_eq!(sha256(RETAINED_967184_BYTES), RETAINED_967184_SHA256);
					parse_catalog_with_tools(RETAINED_967184_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained4a5 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_4A5_BYTES.len(), 439593);
					assert_eq!(sha256(RETAINED_4A5_BYTES), RETAINED_4A5_SHA256);
					parse_catalog_with_tools(RETAINED_4A5_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedEbe => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_EBE_BYTES.len(), 440719);
					assert_eq!(sha256(RETAINED_EBE_BYTES), RETAINED_EBE_SHA256);
					parse_catalog_with_tools(RETAINED_EBE_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained6b68 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_6B68_BYTES.len(), 451039);
					assert_eq!(sha256(RETAINED_6B68_BYTES), RETAINED_6B68_SHA256);
					parse_catalog_with_tools(RETAINED_6B68_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained28673 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_28673_BYTES.len(), 451075);
					assert_eq!(sha256(RETAINED_28673_BYTES), RETAINED_28673_SHA256);
					parse_catalog_with_tools(RETAINED_28673_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained82f8 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_82F8_BYTES.len(), 451319);
					assert_eq!(sha256(RETAINED_82F8_BYTES), RETAINED_82F8_SHA256);
					parse_catalog_with_tools(RETAINED_82F8_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedE2f => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_E2F_BYTES.len(), 451950);
					assert_eq!(sha256(RETAINED_E2F_BYTES), RETAINED_E2F_SHA256);
					parse_catalog_with_tools(RETAINED_E2F_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::RetainedB23 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_B23_BYTES.len(), 451356);
					assert_eq!(sha256(RETAINED_B23_BYTES), RETAINED_B23_SHA256);
					parse_catalog_with_tools(RETAINED_B23_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained676 => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_676_BYTES.len(), 451842);
					assert_eq!(sha256(RETAINED_676_BYTES), RETAINED_676_SHA256);
					parse_catalog_with_tools(RETAINED_676_BYTES, TOOLS)
				})
			}
			#[cfg(not(hia_c703_native_contract))]
			ContractKind::Retained12d => {
				static RETAINED: OnceLock<Catalog> = OnceLock::new();
				RETAINED.get_or_init(|| {
					assert_eq!(RETAINED_12D_BYTES.len(), 451805);
					assert_eq!(sha256(RETAINED_12D_BYTES), RETAINED_12D_SHA256);
					parse_catalog_with_tools(RETAINED_12D_BYTES, TOOLS)
				})
			}
		}
	}

	pub(crate) fn validate_input(self, tool: &str, arguments: &Value) -> Result<()> {
		validate_input_with_catalog(self.catalog(), tool, arguments)
	}

	pub(crate) fn validate_output(self, tool: &str, result: &Value) -> Result<()> {
		validate_output_with_catalog(self.catalog(), tool, result)
	}
}

pub(super) fn sha256(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

pub(super) fn catalog_sha256() -> String {
	sha256(CATALOG_BYTES)
}

/// The real router uses the same build-selected contract as its schema validators.
pub(super) fn description(name: &str) -> String {
	catalog()
		.tools
		.get(name)
		.map(|tool| tool.description.clone())
		.unwrap_or_default()
}

pub(super) fn macos_scalar_input_schema(name: &str) -> Arc<JsonObject> {
	ContractView::macos_scalar()
		.catalog()
		.tools
		.get(name)
		.map(|tool| Arc::clone(&tool.input))
		.unwrap_or_else(|| Arc::new(Map::from_iter([("not".into(), json!({}))])))
}

pub(super) fn macos_scalar_output_schema(name: &str) -> Arc<JsonObject> {
	ContractView::macos_scalar()
		.catalog()
		.tools
		.get(name)
		.map(|tool| Arc::clone(&tool.output))
		.unwrap_or_else(|| Arc::new(Map::from_iter([("not".into(), json!({}))])))
}

pub(super) fn macos_scalar_description(name: &str) -> String {
	ContractView::macos_scalar()
		.catalog()
		.tools
		.get(name)
		.map(|tool| tool.description.clone())
		.unwrap_or_default()
}

pub(super) fn linux_owned_input_schema(name: &str) -> Arc<JsonObject> {
	ContractView::linux_owned()
		.catalog()
		.tools
		.get(name)
		.map(|tool| Arc::clone(&tool.input))
		.unwrap_or_else(|| Arc::new(Map::from_iter([("not".into(), json!({}))])))
}

pub(super) fn linux_owned_output_schema(name: &str) -> Arc<JsonObject> {
	ContractView::linux_owned()
		.catalog()
		.tools
		.get(name)
		.map(|tool| Arc::clone(&tool.output))
		.unwrap_or_else(|| Arc::new(Map::from_iter([("not".into(), json!({}))])))
}

pub(super) fn linux_owned_description(name: &str) -> String {
	ContractView::linux_owned()
		.catalog()
		.tools
		.get(name)
		.map(|tool| tool.description.clone())
		.unwrap_or_default()
}

pub(super) fn input_schema(name: &str) -> Arc<JsonObject> {
	catalog()
		.tools
		.get(name)
		.map(|t| Arc::clone(&t.input))
		.unwrap_or_else(|| Arc::new(Map::from_iter([("not".into(), json!({}))])))
}

pub(super) fn output_schema(name: &str) -> Arc<JsonObject> {
	catalog()
		.tools
		.get(name)
		.map(|t| Arc::clone(&t.output))
		.unwrap_or_else(|| Arc::new(Map::from_iter([("not".into(), json!({}))])))
}

fn validate_vocabulary(schema: &Value, patterns: &mut BTreeMap<String, Regex>) -> Result<()> {
	if schema.is_boolean() {
		return Ok(());
	}
	let fields = schema
		.as_object()
		.context("schema must be object or boolean")?;
	for (key, value) in fields {
		match key.as_str() {
			"$schema" | "description" | "type" | "const" | "enum" | "required" | "minimum"
			| "maximum" | "minLength" | "maxLength" | "minItems" | "maxItems" | "uniqueItems" => {}
			"pattern" => {
				let pattern = value.as_str().context("schema pattern must be text")?;
				patterns.insert(pattern.into(), Regex::new(pattern)?);
			}
			"properties" => {
				for subschema in value
					.as_object()
					.context("properties must be object")?
					.values()
				{
					validate_vocabulary(subschema, patterns)?;
				}
			}
			"additionalProperties" | "items" | "contains" | "not" | "if" | "then" | "else" => {
				validate_vocabulary(value, patterns)?;
			}
			"oneOf" | "anyOf" | "allOf" => {
				for subschema in value
					.as_array()
					.context("schema alternatives must be array")?
				{
					validate_vocabulary(subschema, patterns)?;
				}
			}
			_ => bail!("unimplemented HIA schema keyword: {key}"),
		}
	}
	Ok(())
}

fn matches_type(value: &Value, kind: &str) -> bool {
	match kind {
		"object" => value.is_object(),
		"array" => value.is_array(),
		"string" => value.is_string(),
		"boolean" => value.is_boolean(),
		"null" => value.is_null(),
		"integer" => {
			value.as_i64().is_some()
				|| value.as_u64().is_some()
				|| value
					.as_f64()
					.is_some_and(|number| number.is_finite() && number.fract() == 0.0)
		}
		"number" => value.is_number(),
		_ => false,
	}
}

#[cfg(test)]
fn check(schema: &Value, value: &Value, path: &str, depth: usize) -> Result<()> {
	check_with_catalog(catalog(), schema, value, path, depth)
}

fn check_with_catalog(
	catalog: &Catalog,
	schema: &Value,
	value: &Value,
	path: &str,
	depth: usize,
) -> Result<()> {
	if depth > 64 {
		bail!("HIA schema validation depth exceeded");
	}
	if let Some(allow) = schema.as_bool() {
		if !allow {
			bail!("{path}: value is forbidden");
		}
		return Ok(());
	}
	let rule = schema.as_object().context("invalid embedded HIA schema")?;
	check_object_with_catalog(catalog, rule, value, path, depth)
}

// Catalog roots are already immutable objects; borrow them without cloning their tree.
fn check_object_with_catalog(
	catalog: &Catalog,
	rule: &JsonObject,
	value: &Value,
	path: &str,
	depth: usize,
) -> Result<()> {
	if depth > 64 {
		bail!("HIA schema validation depth exceeded");
	}
	if let Some(kind) = rule.get("type") {
		let valid = kind.as_str().is_some_and(|kind| matches_type(value, kind))
			|| kind.as_array().is_some_and(|kinds| {
				kinds
					.iter()
					.any(|kind| kind.as_str().is_some_and(|kind| matches_type(value, kind)))
			});
		if !valid {
			bail!("{path}: unexpected JSON type");
		}
	}
	if rule.get("const").is_some_and(|expected| expected != value) {
		bail!("{path}: value differs from the required constant");
	}
	if let Some(choices) = rule.get("enum").and_then(Value::as_array) {
		if !choices.contains(value) {
			bail!("{path}: unsupported value");
		}
	}
	for kind in ["oneOf", "anyOf", "allOf"] {
		if let Some(choices) = rule.get(kind).and_then(Value::as_array) {
			let matched = choices
				.iter()
				.filter(|choice| {
					check_with_catalog(catalog, choice, value, path, depth + 1).is_ok()
				})
				.count();
			if (kind == "oneOf" && matched != 1)
				|| (kind == "anyOf" && matched == 0)
				|| (kind == "allOf" && matched != choices.len())
			{
				bail!("{path}: {kind} constraints are not satisfied");
			}
		}
	}
	if let Some(forbidden) = rule.get("not") {
		if check_with_catalog(catalog, forbidden, value, path, depth + 1).is_ok() {
			bail!("{path}: forbidden field combination");
		}
	}
	if let Some(condition) = rule.get("if") {
		let selected = if check_with_catalog(catalog, condition, value, path, depth + 1).is_ok() {
			"then"
		} else {
			"else"
		};
		if let Some(consequence) = rule.get(selected) {
			check_with_catalog(catalog, consequence, value, path, depth + 1)?;
		}
	}
	if let Some(object) = value.as_object() {
		if let Some(required) = rule.get("required").and_then(Value::as_array) {
			for key in required {
				let key = key.as_str().context("invalid embedded required key")?;
				if !object.contains_key(key) {
					bail!("{path}.{key}: required field is absent");
				}
			}
		}
		let properties = rule.get("properties").and_then(Value::as_object);
		for (key, item) in object {
			if let Some(subschema) = properties.and_then(|props| props.get(key)) {
				check_with_catalog(
					catalog,
					subschema,
					item,
					&format!("{path}.{key}"),
					depth + 1,
				)?;
			} else if let Some(other) = rule.get("additionalProperties") {
				check_with_catalog(catalog, other, item, &format!("{path}.{key}"), depth + 1)?;
			}
		}
	}
	if let Some(items) = value.as_array() {
		for (key, lower) in [("minItems", true), ("maxItems", false)] {
			if let Some(bound) = rule.get(key).and_then(Value::as_u64) {
				if (lower && (items.len() as u64) < bound)
					|| (!lower && (items.len() as u64) > bound)
				{
					bail!("{path}: array length is outside its bound");
				}
			}
		}
		if rule.get("uniqueItems") == Some(&Value::Bool(true)) {
			for (index, item) in items.iter().enumerate() {
				if items[..index].contains(item) {
					bail!("{path}: repeated array item");
				}
			}
		}
		if let Some(item_schema) = rule.get("items") {
			for (index, item) in items.iter().enumerate() {
				check_with_catalog(
					catalog,
					item_schema,
					item,
					&format!("{path}[{index}]"),
					depth + 1,
				)?;
			}
		}
		if let Some(contains) = rule.get("contains") {
			if !items
				.iter()
				.any(|item| check_with_catalog(catalog, contains, item, path, depth + 1).is_ok())
			{
				bail!("{path}: required array member is absent");
			}
		}
	}
	if let Some(text) = value.as_str() {
		for (key, lower) in [("minLength", true), ("maxLength", false)] {
			if let Some(bound) = rule.get(key).and_then(Value::as_u64) {
				let count = text.chars().count() as u64;
				if (lower && count < bound) || (!lower && count > bound) {
					bail!("{path}: string length is outside its bound");
				}
			}
		}
		if let Some(pattern) = rule.get("pattern").and_then(Value::as_str) {
			if !catalog
				.patterns
				.get(pattern)
				.is_some_and(|pattern| pattern.is_match(text))
			{
				bail!("{path}: string does not match its declared pattern");
			}
			// JSON numbers cannot losslessly represent every generation. The
			// protocol uses decimal strings and still rejects values above u64.
			if pattern == "^(0|[1-9][0-9]{0,19})$" && text.parse::<u64>().is_err() {
				bail!("{path}: unsigned decimal exceeds u64");
			}
		}
	}
	if let Some(number) = value.as_f64() {
		if rule
			.get("minimum")
			.and_then(Value::as_f64)
			.is_some_and(|min| number < min)
			|| rule
				.get("maximum")
				.and_then(Value::as_f64)
				.is_some_and(|max| number > max)
		{
			bail!("{path}: number is outside its bound");
		}
	}
	Ok(())
}

pub(super) fn validate_input(tool: &str, arguments: &Value) -> Result<()> {
	ContractView::current().validate_input(tool, arguments)
}

fn validate_input_with_catalog(catalog: &Catalog, tool: &str, arguments: &Value) -> Result<()> {
	if tool == "hia_resource_read" {
		let fields = arguments
			.as_object()
			.context("resource arguments must be an object")?;
		if fields
			.keys()
			.any(|key| !matches!(key.as_str(), "uri" | "max_bytes"))
		{
			bail!("unknown HIA resource argument");
		}
		let uri = fields
			.get("uri")
			.and_then(Value::as_str)
			.context("HIA resource URI absent")?;
		if !valid_uri(uri) {
			bail!("invalid HIA artifact URI");
		}
		if fields.get("max_bytes").is_some_and(|size| {
			!size
				.as_u64()
				.is_some_and(|size| (512..=65536).contains(&size))
		}) {
			bail!("HIA resource page bound must be 512..65536");
		}
		return Ok(());
	}
	let schema = catalog.tools.get(tool).context("unregistered HIA tool")?;
	check_object_with_catalog(catalog, schema.input.as_ref(), arguments, "arguments", 0)?;
	// JSON escaping can expand a legal 65,536-character capture beyond 256 KiB.
	// The provider separately bounds the complete bound worker envelope.
	if serde_json::to_vec(arguments)?.len() > MAX_WORKER_BYTES {
		bail!("HIA arguments exceed the admitted serialized bound");
	}
	Ok(())
}

pub(super) fn validate_output(tool: &str, result: &Value) -> Result<()> {
	ContractView::current().validate_output(tool, result)
}

fn validate_output_with_catalog(catalog: &Catalog, tool: &str, result: &Value) -> Result<()> {
	let name = if tool == "hia_resource_read" {
		"hia_read"
	} else {
		tool
	};
	let schema = catalog.tools.get(name).context("unregistered HIA result")?;
	check_object_with_catalog(catalog, schema.output.as_ref(), result, "response", 0)?;
	if name == "hia_slot_status" && result["status"] == "completed" {
		// JSON Schema numeric comparisons use f64, which rounds the u64 upper
		// edge. The snapshot count must still be one exact unsigned integer.
		result["result"]["in_flight_leases"]
			.as_u64()
			.context("HIA slot lease count is not an exact u64")?;
	}
	Ok(())
}

pub(super) fn valid_uri(uri: &str) -> bool {
	uri.strip_prefix("hia://artifacts/").is_some_and(|suffix| {
		!suffix.is_empty()
			&& suffix.len() <= 192
			&& suffix.as_bytes()[0].is_ascii_alphanumeric()
			&& suffix
				.bytes()
				.all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
	})
}

pub(super) fn wire(response: Value) -> Result<CallToolResult> {
	let text = serde_json::to_string(&response)?;
	let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
	result.is_error = Some(matches!(
		response["status"].as_str(),
		Some("rejected" | "unknown")
	));
	result.structured_content = Some(response);
	if serde_json::to_vec(&result)?.len() > crate::utils::truncation::MAX_RESULT_BYTES {
		bail!("HIA serialized MCP response exceeds the runtime limit");
	}
	Ok(result)
}

#[cfg(test)]
#[path = "hia_contract_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "hia_contract_retained_tests.rs"]
mod retained_tests;

#[cfg(test)]
#[path = "hia_slot_status_contract_tests.rs"]
mod slot_status_tests;

#[cfg(all(test, not(hia_c703_native_contract)))]
#[path = "hia_complete_pipeline_contract_tests.rs"]
mod complete_pipeline_contract_tests;

#[cfg(all(test, not(hia_c703_native_contract)))]
#[path = "hia_scalar_equivalence_contract_tests.rs"]
mod scalar_equivalence_contract_tests;

#[cfg(test)]
#[path = "hia_contract_borrow_tests.rs"]
mod borrow_tests;

#[cfg(test)]
#[path = "hia_contract_b23_retained_tests.rs"]
mod b23_retained_tests;

#[cfg(test)]
#[path = "hia_contract_676_retained_tests.rs"]
mod retained_676_tests;

#[cfg(test)]
#[path = "hia_current_catalog_tests.rs"]
pub(super) mod current_catalog_tests;
