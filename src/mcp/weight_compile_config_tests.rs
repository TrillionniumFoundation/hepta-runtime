// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Compiler policy defaults preserve old identities; configuration never comes from an MCP request.
use super::*;
use serde_json::json;
fn config()->RuntimeConfig {
    serde_json::from_value(json!({"state_dir":"/private/state","controller_workspace_roots":["/work"],
        "hosts":{"fixture":{"ssh_target":"fixture","remote_state_dir":"/remote"}}})).unwrap()
}
#[test]
fn shared_cosine_compiler_disabled_field_does_not_change_existing_policy_bytes() {
    let config=config();
    let value=serde_json::to_value(&config).unwrap();
    assert!(value.get("shared_cosine_compiler").is_none());
    assert!(config.shared_cosine_compiler.is_none());
    validate(&config).unwrap();
}
#[test]
fn shared_cosine_compiler_pin_is_administrator_scope_and_changes_policy() {
    let mut config=config();
    let old=serde_json::to_vec(&config).unwrap();
    config.shared_cosine_compiler=Some(SharedCosineCompilerProfile {
        executable:"/usr/local/libexec/hepta-compiler".into(),executable_sha256:"a".repeat(64)});
    validate(&config).unwrap();
    assert_ne!(serde_json::to_vec(&config).unwrap(),old);
    for path in ["relative","/work/compiler","/private/state/compiler","/opt/../bin/compiler"] {
        config.shared_cosine_compiler.as_mut().unwrap().executable=path.into();
        assert!(validate(&config).is_err(),"{path}");
    }
}
