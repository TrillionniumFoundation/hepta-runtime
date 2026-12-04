
pub fn oracle_view(raw: &str, mode: &str) -> Value {
    let params = match serde_json::from_str::<CertificateParams>(raw) {
        Ok(value) => value,
        Err(error) => return json!({"typed_error":error.to_string()}),
    };
    let canonical = serde_json::to_string(&params).unwrap();
    let value = serde_json::to_value(&params).unwrap();
    if mode == "solve" {
        return match solve(&params) {
            Ok(result) => json!({"ok":result,"canonical":canonical}),
            Err(error) => json!({"error":error.to_string(),"canonical":canonical}),
        };
    }
    let admitted = match validate(&params, Instant::now()+Duration::from_secs(30)) {
        Ok((center, digest, count)) => json!({"center":center,"sha256":digest,"bytes":count}),
        Err(error) => json!({"error":error.to_string()}),
    };
    json!({"parameters":value,"canonical":canonical,"admitted":admitted})
}

pub fn oracle_write_trace(raw: &str) -> Value {
    let params = match serde_json::from_str::<CertificateParams>(raw) {
        Ok(value) => value,
        Err(error) => return json!({"typed_error":error.to_string()}),
    };
    struct Trace { writes: Vec<Vec<u8>> }
    impl Write for Trace {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.writes.push(data.to_vec());
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut trace = Trace { writes: Vec::new() };
    serde_json::to_writer(&mut trace, &params).unwrap();
    json!({"writes":trace.writes.iter().map(hex).collect::<Vec<_>>()})
}

pub fn oracle_public_params(raw: &str) -> Value {
    let value: Value = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(error) => return json!({"value_error":error.to_string()}),
    };
    let canonical_value = serde_json::to_string(&value).unwrap();
    match serde_json::from_value::<CertificateParams>(value) {
        Ok(params) => json!({"canonical_value":canonical_value,"canonical_typed":serde_json::to_string(&params).unwrap()}),
        Err(error) => json!({"canonical_value":canonical_value,"typed_error":error.to_string()}),
    }
}

pub async fn oracle_public_handler(raw: &str, modern: bool) -> Value {
    use rmcp::handler::server::tool::{parse_json_object, IntoCallToolResult};
    let value: Value = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(error) => return json!({"value_error":error.to_string()}),
    };
    let canonical_value=serde_json::to_string(&value).unwrap();
    let object=match value {
        Value::Object(value) => value,
        _ => return json!({"upstream_object_domain":true,"canonical_value":canonical_value}),
    };
    let params=match parse_json_object::<CertificateParams>(object) {
        Ok(value) => value,
        Err(error) => return json!({"canonical_value":canonical_value,"kind":1,"payload":serde_json::to_value(error).unwrap()}),
    };
    let result:Result<String,String>=verify(params).await.map_err(|error|error.to_string());
    match result.into_call_tool_result() {
        Ok(rmcp::model::CallToolResponse::Complete(result))=> {
            let mut result=rmcp::model::ServerResult::CallToolResult(result);
            if modern { result.fill_missing_cache_hints(); } else { result.strip_result_type_for_legacy_peer(); }
            json!({"canonical_value":canonical_value,"kind":0,"payload":serde_json::to_value(result).unwrap()})
        },
        Ok(_)=>panic!("ordinary certificate handler returned a non-complete response"),
        Err(error)=>json!({"canonical_value":canonical_value,"kind":1,"payload":serde_json::to_value(error).unwrap()}),
    }
}

pub async fn oracle_public_busy_handler(raw: &str, modern: bool) -> Value {
    // Hold the original semaphore permits; the complete original SDK handler
    // still owns deserialization, capacity admission and response construction.
    let shared=VERIFIERS.get_or_init(|| Arc::new(Semaphore::new(2))).clone();
    let first=shared.clone().try_acquire_owned().unwrap();
    let second=shared.try_acquire_owned().unwrap();
    let result=oracle_public_handler(raw,modern).await;
    drop(second);
    drop(first);
    result
}
