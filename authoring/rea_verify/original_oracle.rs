extern crate self as rmcp;
pub use schemars;
mod rea_evidence;
mod rea_files;
mod runtime {
    use std::path::PathBuf;
    use std::sync::{OnceLock, RwLock};
    #[derive(Clone)]
    pub struct RuntimeConfig { pub controller_workspace_roots: Vec<PathBuf> }
    static ROOTS: OnceLock<RwLock<Vec<PathBuf>>> = OnceLock::new();
    pub fn set_roots(roots: Vec<PathBuf>) { *ROOTS.get_or_init(|| RwLock::new(Vec::new())).write().unwrap() = roots; }
    pub fn runtime_config() -> anyhow::Result<RuntimeConfig> {
        Ok(RuntimeConfig { controller_workspace_roots: ROOTS.get_or_init(|| RwLock::new(Vec::new())).read().unwrap().clone() })
    }
}
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
fn hex(value: &[u8]) -> String {
    const CHARS: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(value.len() * 2);
    for x in value { result.push(CHARS[(x >> 4) as usize] as char); result.push(CHARS[(x & 15) as usize] as char); }
    result
}
fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len()).step_by(2).map(|i| u8::from_str_radix(&value[i..i+2],16).unwrap()).collect()
}
fn main() -> anyhow::Result<()> {
    let root = std::env::args().nth(1).expect("private fixture directory required");
    let root = Path::new(&root).canonicalize()?;
    let executor = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let input = io::stdin(); let mut output = io::BufWriter::new(io::stdout().lock());
    for (sequence, line) in input.lock().lines().enumerate() {
        let line = line?; let request: Value = serde_json::from_str(&line)?;
        let operation = request["operation"].as_str().unwrap_or("verify");
        let result = if operation == "params" {
            match serde_json::from_value::<rea_evidence::VerifyEvidenceParams>(request["input"].clone()) {
                Ok(params) => json!({"ok":true,"path_hex":hex(params.path.as_bytes())}),
                Err(error) => json!({"ok":false,"error":error.to_string()}),
            }
        } else {
            let path = if operation == "path" {
                runtime::set_roots(request["roots"].as_array().unwrap().iter().map(|r| PathBuf::from(r.as_str().unwrap())).collect());
                PathBuf::from(request["path"].as_str().unwrap())
            } else {
                let path = root.join("evidence.json");
                let bytes = if operation == "raw_hex" { decode_hex(request["bytes_hex"].as_str().unwrap()) }
                    else { request["record_json"].as_str().unwrap().as_bytes().to_vec() };
                std::fs::write(&path, bytes)?;
                runtime::set_roots(vec![root.clone()]); path
            };
            match executor.block_on(rea_evidence::verify_evidence(rea_evidence::VerifyEvidenceParams { path: path.to_str().unwrap().to_string() })) {
                Ok(text) => json!({"ok":true,"text_hex":hex(text.as_bytes())}),
                Err(error) => json!({"ok":false,"text_hex":hex(error.to_string().as_bytes()),"chain":format!("{error:#}")}),
            }
        };
        let canonical_input = if operation == "params" { Value::String(serde_json::to_string(&request["input"])?) } else { Value::Null };
        let row = json!({"sequence":sequence,"ordinal":request["ordinal"],"label":request["label"],"operation":operation,"canonical_input":canonical_input,"result":result});
        serde_json::to_writer(&mut output, &row)?; output.write_all(b"\n")?;
    }
    output.flush()?; Ok(())
}
