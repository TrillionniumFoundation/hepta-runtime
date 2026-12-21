// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::json;

#[test]
fn joint196_mcp_registered_routes_are_runtime_only_and_read_only() {
    let selected:Vec<_>=OctofsServer::tool_router().list_all().into_iter()
        .filter(|t|super::super::weight_joint196_tools::TOOLS.contains(&t.name.as_ref()))
        .map(|t|serde_json::to_value(t).unwrap()).collect();
    assert_eq!(selected.len(),4);
    for t in selected {
        let name=t["name"].as_str().unwrap();assert!(RUNTIME_TOOL_NAMES.contains(&name));
        assert_eq!(t["inputSchema"]["additionalProperties"],false);
        assert_eq!(t["annotations"]["readOnlyHint"],true);
        assert_eq!(t["annotations"]["idempotentHint"],true);
        assert_eq!(t["annotations"]["openWorldHint"],false);
        let properties=t["inputSchema"]["properties"].as_object().unwrap();
        for forbidden in ["approved_evidence","source_path","target_path","weights","rows","registry_path","kernel_path","compiler","profile_path","state_dir"] {
            assert!(!properties.contains_key(forbidden),"{name}: {forbidden}");
        }
    }
}

#[tokio::test]
async fn joint196_mcp_disabled_handlers_do_not_read_or_mutate_artifacts() {
    assert!(!super::super::weight_joint196_tools::enabled());
    let root=tempfile::tempdir().unwrap();let server=OctofsServer::with_root(root.path().to_path_buf());
    let catalog=json!({"expected_registry_sha256":"a".repeat(64)});
    let prepare=json!({"expected_registry_sha256":"a".repeat(64),"plan_key":"synthetic"});
    let inverse=json!({"expected_registry_sha256":"a".repeat(64),"plan_key":"synthetic","expected_plan_sha256":"b".repeat(64)});
    let mut linear=inverse.clone();linear["batch_key"]=json!("batch");
    let results=[
        server.weight_joint196_catalog(Parameters(serde_json::from_value(catalog).unwrap())).await,
        server.weight_joint196_prepare(Parameters(serde_json::from_value(prepare).unwrap())).await,
        server.weight_joint196_check_linear(Parameters(serde_json::from_value(linear).unwrap())).await,
        server.weight_joint196_prepare_inverse(Parameters(serde_json::from_value(inverse).unwrap())).await,
    ];
    for result in results {assert!(result.unwrap_err().contains("disabled"));}
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(),0);
}
