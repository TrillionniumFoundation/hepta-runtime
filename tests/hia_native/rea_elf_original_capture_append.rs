

// Additive qualification forwarding. Every original test body above is unchanged.
// This observer retains exact original inputs and outputs; it never supplies a parser result.
static QA_CAPTURE_SEQUENCE: std::sync::Mutex<u64> = std::sync::Mutex::new(0);

fn qa_capture(
    operation: u64, options: u64, max_file_bytes: u64, max_entries: u32,
    artifact_bytes: u64, path: &str, sha256: &str, raw: &[u8],
    result: &serde_json::Value,
) {
    let folder = std::path::PathBuf::from(
        std::env::var_os("HIA_ELF_CAPTURE_DIR").expect("explicit capture directory"));
    let mut sequence = QA_CAPTURE_SEQUENCE.lock().unwrap();
    let index = *sequence;
    *sequence += 1;
    let mut request = Vec::new();
    request.extend_from_slice(b"HREELFO1");
    for value in [
        operation, options, max_file_bytes, u64::from(max_entries), artifact_bytes,
        path.len() as u64, sha256.len() as u64, raw.len() as u64,
    ] {
        request.extend_from_slice(&value.to_le_bytes());
    }
    request.extend_from_slice(path.as_bytes());
    request.extend_from_slice(sha256.as_bytes());
    request.extend_from_slice(raw);
    let response = serde_json::to_vec(result).unwrap();
    let request_name = format!("{index:06}.request.bin");
    let response_name = format!("{index:06}.original.json");
    for (name, bytes) in [(&request_name, &request), (&response_name, &response)] {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true)
            .open(folder.join(name)).unwrap();
        file.write_all(bytes).unwrap();
    }
    let row = serde_json::json!({
        "index": index, "method": std::thread::current().name(),
        "operation": operation, "options": options,
        "request": request_name, "request_bytes": request.len(),
        "request_sha256": hex(&Sha256::digest(&request)),
        "response": response_name, "response_bytes": response.len(),
        "response_sha256": hex(&Sha256::digest(&response)),
    });
    let mut manifest = std::fs::OpenOptions::new().create(true).append(true)
        .open(folder.join("index.jsonl")).unwrap();
    serde_json::to_writer(&mut manifest, &row).unwrap();
    manifest.write_all(b"\n").unwrap();
}

fn parse_elf_notes(
    bytes: &[u8], artifact: ElfNotesArtifact, max_file_bytes: u64, max_entries: u32,
) -> Result<ElfNotesReport, ElfNotesFailure> {
    let observed = artifact.clone();
    let result = super::parse_elf_notes(bytes, artifact, max_file_bytes, max_entries);
    let response = match &result {
        Ok(report) => serde_json::json!({"ok": report}),
        Err(error) => serde_json::json!({"error": error, "display": error.to_string()}),
    };
    qa_capture(1, 0, max_file_bytes, max_entries, observed.bytes,
               &observed.path, &observed.sha256, bytes, &response);
    result
}

mod compression {
    pub(super) use super::super::compression::DecodedNames;

    pub(super) fn decode_names(
        raw: &[u8], wide: bool, little: bool, source_bytes: u64, max_file_bytes: u64,
    ) -> Result<DecodedNames, super::ElfNotesFailure> {
        let result = super::super::compression::decode_names(
            raw, wide, little, source_bytes, max_file_bytes);
        let response = match &result {
            Ok(DecodedNames::Available(bytes)) =>
                serde_json::json!({"ok":{"available_hex": super::hex(bytes)}}),
            Ok(DecodedNames::Unsupported(kind)) =>
                serde_json::json!({"ok":{"unsupported":kind}}),
            Err(error) => serde_json::json!({"error":error,"display":error.to_string()}),
        };
        super::qa_capture(2, u64::from(wide) | (u64::from(little) << 1),
                          max_file_bytes, 0, source_bytes, "", "", raw, &response);
        result
    }
}
