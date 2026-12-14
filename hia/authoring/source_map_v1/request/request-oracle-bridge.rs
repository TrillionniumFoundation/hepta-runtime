

// Request-only observation bridge. Original validation and SHA implementations remain unchanged.
pub fn request_oracle_entry(input: &serde_json::Value) -> serde_json::Value {
    if input["op"] != "request" {
        return oracle_entry(input);
    }
    let result = (|| -> anyhow::Result<serde_json::Value> {
        let request: WorkerRequest = serde_json::from_value(input["request"].clone())?;
        validate_request(&request)?;
        let mode = input["mode"].as_u64().context("request oracle mode required")?;
        if mode > 1 {
            bail!("request oracle mode must be 0 or 1");
        }
        if mode == 0 {
            return Ok(serde_json::json!({"ok":true,"map_bytes":request.text.len(),
                "map_sha256":null,"analysis_sha256":null}));
        }
        let digest = sha256(request.text.as_bytes());
        let identity = analysis_identity(&digest);
        if request.expected_analysis_sha256.as_ref().is_some_and(|v| v != &identity) {
            bail!("source-map input or decoder identity changed");
        }
        Ok(serde_json::json!({"ok":true,"map_bytes":request.text.len(),
            "map_sha256":digest,"analysis_sha256":identity}))
    })();
    match result {
        Ok(value) => value,
        Err(error) => serde_json::json!({"ok":false,"error":format!("{error:#}")}),
    }
}
