// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Test-only access to complete, unchanged original Rust functions.

pub fn fixture_observe(value: &serde_json::Value) -> serde_json::Value {
    if matches!(value["kind"].as_str(), Some("file_load" | "file_verify")) {
        return fixture_file_observe(value);
    }
    fn raw(value: &serde_json::Value, name: &str) -> Vec<u8> {
        let text = value[name].as_str().expect("fixture hex field");
        assert!(text.len() % 2 == 0);
        text.as_bytes().chunks_exact(2)
            .map(|bytes| u8::from_str_radix(std::str::from_utf8(bytes).unwrap(), 16).unwrap())
            .collect()
    }
    fn encoded(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    fn path(value: &serde_json::Value, name: &str) -> PathBuf {
        PathBuf::from(std::ffi::OsString::from_vec(raw(value, name)))
    }
    fn stamp(value: &serde_json::Value) -> Stamp {
        let values = value.as_array().expect("fixture stamp");
        assert_eq!(values.len(), 10);
        let words: Vec<u64> = values.iter().map(|word| word.as_u64().unwrap()).collect();
        Stamp {
            dev: words[0], ino: words[1], uid: words[2].try_into().unwrap(),
            mode: words[3].try_into().unwrap(), nlink: words[4], len: words[5],
            mtime: (words[6] as i64, words[7] as i64), ctime: (words[8] as i64, words[9] as i64),
        }
    }
    fn stamped(value: &Stamp) -> serde_json::Value {
        serde_json::json!([
            value.dev, value.ino, value.uid as u64, value.mode as u64,
            value.nlink, value.len, value.mtime.0 as u64, value.mtime.1 as u64,
            value.ctime.0 as u64, value.ctime.1 as u64,
        ])
    }
    let result: Result<serde_json::Value> = (|| {
        match value["kind"].as_str().expect("fixture kind") {
            "absolute" => {
                absolute(&path(value, "path"))?;
                Ok(serde_json::Value::Null)
            }
            "hex" => {
                let bytes = hex_digest(value["text"].as_str().unwrap())?;
                Ok(serde_json::json!({"digest": encoded(&bytes)}))
            }
            "config" => {
                validate_config(&raw(value, "bytes"), &path(value, "known"))?;
                Ok(serde_json::Value::Null)
            }
            "name" => Ok(serde_json::json!({
                "valid": crate::mcp::runtime::config::valid_name(value["text"].as_str().unwrap())
            })),
            "agent" => {
                let bytes = raw(value, "bytes");
                let digest = agent_identities(&bytes)?;
                Ok(serde_json::json!({
                    "digest": encoded(&digest),
                    "count": u32::from_be_bytes(bytes[1..5].try_into().unwrap()),
                }))
            }
            "file" => {
                let links = if value["fixed_refusal"].as_bool().unwrap() {
                    FileLinks::FixedRefusal
                } else {
                    FileLinks::Single
                };
                let (_file, stamp) = checked_file(
                    &path(value, "path"),
                    value["maximum"].as_u64().unwrap().try_into().unwrap(),
                    value["private"].as_bool().unwrap(),
                    value["executable"].as_bool().unwrap(), links)?;
                Ok(serde_json::json!({"stamp": stamped(&stamp)}))
            }
            "same" => {
                let left = stamp(&value["left"]);
                let right = stamp(&value["right"]);
                Ok(serde_json::json!({
                    "equal": if value["directory"].as_bool().unwrap() {
                        left.same_directory(&right)
                    } else {
                        left == right
                    }
                }))
            }
            "socket" => {
                let stamp = socket_stamp_inner(
                    &path(value, "path"), value["strict"].as_bool().unwrap())?;
                Ok(serde_json::json!({"stamp": stamped(&stamp)}))
            }
            "directory" => {
                let stamp = private_directory(&path(value, "path"))?;
                Ok(serde_json::json!({"stamp": stamped(&stamp)}))
            }
            _ => panic!("unknown fixture operation"),
        }
    })();
    match result {
        Ok(value) => serde_json::json!({"ok": true, "value": value}),
        Err(error) => serde_json::json!({"ok": false, "error": error.to_string()}),
    }
}


fn fixture_file_observe(value: &serde_json::Value) -> serde_json::Value {
    use std::cell::Cell;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::PermissionsExt;
    fn raw(value: &serde_json::Value, name: &str) -> Vec<u8> {
        let text = value[name].as_str().expect("fixture hex field");
        assert!(text.len() % 2 == 0);
        text.as_bytes().chunks_exact(2)
            .map(|bytes| u8::from_str_radix(std::str::from_utf8(bytes).unwrap(), 16).unwrap())
            .collect()
    }
    fn encoded(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    fn stamped(value: &Stamp) -> serde_json::Value {
        serde_json::json!([
            value.dev, value.ino, value.uid as u64, value.mode as u64,
            value.nlink, value.len, value.mtime.0 as u64, value.mtime.1 as u64,
            value.ctime.0 as u64, value.ctime.1 as u64,
        ])
    }
    fn stamp(value: &serde_json::Value) -> Stamp {
        let words: Vec<u64> = value.as_array().unwrap().iter()
            .map(|word| word.as_u64().unwrap()).collect();
        assert_eq!(words.len(), 10);
        Stamp { dev: words[0], ino: words[1], uid: words[2].try_into().unwrap(),
            mode: words[3].try_into().unwrap(), nlink: words[4], len: words[5],
            mtime: (words[6] as i64, words[7] as i64),
            ctime: (words[8] as i64, words[9] as i64) }
    }
    let path = PathBuf::from(std::ffi::OsString::from_vec(raw(value, "path")));
    let checks = Cell::new(0u64);
    let result: Result<serde_json::Value> = (|| {
        let links = if value["fixed_refusal"].as_bool().unwrap() {
            FileLinks::FixedRefusal
        } else { FileLinks::Single };
        let maximum: usize = value["maximum"].as_u64().unwrap().try_into().unwrap();
        let private = value["private"].as_bool().unwrap();
        let executable = value["executable"].as_bool().unwrap();
        if value["kind"] == "file_load" {
            let (pinned, bytes) = PinnedFile::load_with_links(&path, value["expected"].as_str(),
                maximum, private, executable, links)?;
            return Ok(serde_json::json!({
                "stamp": stamped(&pinned.stamp), "digest": encoded(&pinned.digest),
                "bytes": encoded(&bytes),
            }));
        }
        let digest: [u8; 32] = raw(value, "digest").try_into().unwrap();
        let pinned = PinnedFile { path: path.clone(), stamp: stamp(&value["stamp"]),
            digest, maximum, private, executable, links };
        if value["identity"].as_bool().unwrap_or(false) {
            pinned.verify_identity()?;
        } else if !value["checked"].as_bool().unwrap_or(false) {
            pinned.verify()?;
        } else {
            pinned.verify_checked(&|| {
                let count = checks.get() + 1;
                checks.set(count);
                if value["mutate_at"].as_u64() == Some(count) {
                    match value["mutation"].as_str().unwrap() {
                        "overwrite" => {
                            let mut file = std::fs::OpenOptions::new().write(true).open(&path)?;
                            file.seek(SeekFrom::Start(value["offset"].as_u64().unwrap()))?;
                            file.write_all(&[value["byte"].as_u64().unwrap().try_into().unwrap()])?;
                        }
                        "append" => {
                            let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
                            file.write_all(&[value["byte"].as_u64().unwrap().try_into().unwrap()])?;
                        }
                        "truncate" => {
                            std::fs::OpenOptions::new().write(true).open(&path)?
                                .set_len(value["length"].as_u64().unwrap())?;
                        }
                        "replace" => {
                            let target = path.with_extension("replacement");
                            std::fs::write(&target, raw(value, "replacement"))?;
                            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
                            std::fs::rename(&target, &path)?;
                        }
                        "unlink" => std::fs::remove_file(&path)?,
                        _ => panic!("unknown file fixture mutation"),
                    }
                }
                if value["fail_at"].as_u64() == Some(count) {
                    bail!("observation validation cancelled or expired before authority acceptance");
                }
                Ok(())
            })?;
        }
        Ok(serde_json::json!({"stamp": stamped(&pinned.stamp), "digest": encoded(&pinned.digest)}))
    })();
    match result {
        Ok(value) => serde_json::json!({"ok": true, "value": value, "current_checks": checks.get()}),
        Err(error) => serde_json::json!({"ok": false, "error": error.to_string(),
                                       "current_checks": checks.get()}),
    }
}
