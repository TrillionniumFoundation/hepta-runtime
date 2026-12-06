// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// This observer is appended to the complete unchanged original profile.rs.
fn specification_hex(raw: &[u8]) -> String {
    raw.iter().map(|v| format!("{v:02x}")).collect()
}
fn specification_string(value: &str) -> serde_json::Value {
    serde_json::json!({"kind": 1, "bytes": specification_hex(value.as_bytes())})
}
fn specification_path(value: &Path) -> serde_json::Value {
    serde_json::json!({"kind": 6, "bytes": specification_hex(value.as_os_str().as_encoded_bytes())})
}
pub fn fixture_observe(value: &serde_json::Value) -> serde_json::Value {
    let wire = value["raw"].as_str().unwrap().as_bytes();
    assert_eq!(wire.len() % 2, 0);
    let bytes: Vec<u8> = wire.chunks_exact(2).map(|pair| {
        u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
    }).collect();
    match serde_json::from_slice::<Specification>(&bytes) {
        Ok(spec) => serde_json::json!({"ok": true, "fields": [
            specification_string(&spec.schema),
            serde_json::json!({"kind": 2, "value": spec.allow_bounded_cached_authentication}),
            specification_path(&spec.ssh_config),
            specification_string(&spec.ssh_config_sha256),
            specification_path(&spec.known_hosts),
            specification_string(&spec.known_hosts_sha256),
            specification_string(&spec.ssh_sha256),
            specification_string(&spec.false_sha256),
            specification_string(&spec.shell_sha256),
            specification_path(&spec.agent_socket),
            specification_path(&spec.socket_parent),
        ]}),
        Err(error) => {
            let category = match error.classify() {
                serde_json::error::Category::Io => "Io",
                serde_json::error::Category::Syntax => "Syntax",
                serde_json::error::Category::Data => "Data",
                serde_json::error::Category::Eof => "Eof",
            };
            serde_json::json!({"ok": false, "error": error.to_string(),
                "category": category, "line": error.line(), "column": error.column()})
        }
    }
}
