// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn hia_local_contract_is_lossless() {
	let value: Value = serde_json::from_slice(hia_contract::LOCAL_R2_BYTES).unwrap();
	let tools = tool_catalog().unwrap();
	assert_eq!(tools.len(), 12);
	assert_eq!(serde_json::to_value(tools).unwrap(), value["tools"]);
}

#[test]
fn hia_local_selected_folder_is_a_single_component() {
	assert!(folder("release-a45_j"));
	for name in [
		"",
		"..",
		"release-",
		"release-..",
		"release-a/b",
		"release-A",
		"release-a.b",
	] {
		assert!(!folder(name));
	}
}

#[tokio::test]
async fn hia_local_refuses_an_unselected_release_before_worker_start() {
	let root = tempfile::tempdir().unwrap();
	fs::write(
		root.path().join("selected.json"),
		br#"{"folder":"release-selected","release":"stale"}"#,
	)
	.await
	.unwrap();
	let launch = Launch {
		root: root.path().to_owned(),
		sha256: "0".repeat(64),
		profile: Mode::Direct,
	};
	assert!(Endpoint::open(launch).await.is_err());
	assert!(!root.path().join("sessions").exists());
}

#[tokio::test]
async fn hia_local_typed_selection_matches_manifest_digest() {
	let root = tempfile::tempdir().unwrap();
	let files = json!({"typed-graph.json": sha256(b"graph")});
	let path = root.path().join("typed-graph.json");
	fs::write(&path, b"graph").await.unwrap();
	let (name, digest) = selection(root.path(), &files, "typed-graph.json")
		.await
		.unwrap();
	assert_eq!(Path::new(&name), path);
	assert_eq!(digest, sha256(b"graph"));
	fs::write(path, b"changed").await.unwrap();
	assert!(selection(root.path(), &files, "typed-graph.json")
		.await
		.is_err());
	assert!(selection(root.path(), &files, "typed-object.json")
		.await
		.is_err());
}

#[test]
fn hia_local_typed_recipe_binds_exact_installation_path() {
	let mut recipe = json!({
		"catalog_sha256":"catalog", "worker_sha256":"worker",
		"producer":{
			"profile":"hepta.hia.agent.typed-scalar-workspace-elf.v1",
			"native_images":[
				{"role":"graph","manifest_path":"typed-graph.json","image_path":"core-module-graph.image.bin"},
				{"role":"object","manifest_path":"typed-object.json","image_path":"scalar-module-object.image.bin"},
				{"role":"linker","manifest_path":"typed-linker.json","image_path":"elf-linker.image.bin"}
			]
		}
	});
	let a = typed_installation(Path::new("/one"), recipe.clone()).unwrap();
	let b = typed_installation(Path::new("/two"), recipe.clone()).unwrap();
	assert_ne!(a["backend_sha256"], b["backend_sha256"]);
	assert_eq!(a["worker_sha256"], b["worker_sha256"]);
	recipe["producer"]["native_images"][0]["manifest_path"] = json!("other.json");
	assert!(typed_installation(Path::new("/one"), recipe).is_err());
}

#[test]
fn hia_local_r2_cannot_select_a_shared_or_retained_contract() {
	let local = ContractView::local_r2();
	assert_eq!(
		local.sha256(),
		"1c6b0533ec7e9487c82efb79f500ccf7030ac83be9456314dd8bc66255a7362d"
	);
	assert!(!local.is_current());
	assert!(ContractView::for_retained_owner(&local.sha256()).is_err());
	assert_eq!(hia_contract::TOOLS.len(), 11);
	assert_eq!(&hia_contract::LOCAL_R2_TOOLS[..11], hia_contract::TOOLS);
	let mut input = json!({
		"catalog_sha256":local.sha256(),
		"request_key":"read-1",
		"context":{"id":"session", "sha256":"a".repeat(64)},
		"target_slot":"demo"
	});
	assert!(local.validate_input("hia_slot_status", &input).is_ok());
	assert!(ContractView::current()
		.validate_input("hia_slot_status", &input)
		.is_err());
	input["alter_slot"] = json!(true);
	assert!(local.validate_input("hia_slot_status", &input).is_err());
}
