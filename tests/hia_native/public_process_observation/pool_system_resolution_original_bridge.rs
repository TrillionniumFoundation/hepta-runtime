// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Appended to the complete unchanged original profile.rs, for tests only.
fn resolution_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|value| format!("{value:02x}")).collect()
}
fn resolution_raw(value: &serde_json::Value) -> Vec<u8> {
    let raw = value.as_str().expect("hex fixture").as_bytes();
    assert_eq!(raw.len() % 2, 0);
    raw.chunks_exact(2).map(|pair| {
        u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
    }).collect()
}
fn resolution_path(value: &serde_json::Value) -> PathBuf {
    PathBuf::from(std::ffi::OsString::from_vec(resolution_raw(value)))
}
fn resolution_stamp(value: &Stamp) -> serde_json::Value {
    serde_json::json!([value.dev, value.ino, value.uid as u64, value.mode as u64,
        value.nlink, value.len, value.mtime.0 as u64, value.mtime.1 as u64,
        value.ctime.0 as u64, value.ctime.1 as u64])
}
fn resolution_decode_stamp(value: &serde_json::Value) -> Stamp {
    let words: Vec<u64> = value.as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
    assert_eq!(words.len(), 10);
    Stamp { dev: words[0], ino: words[1], uid: words[2].try_into().unwrap(),
        mode: words[3].try_into().unwrap(), nlink: words[4], len: words[5],
        mtime: (words[6] as i64, words[7] as i64), ctime: (words[8] as i64, words[9] as i64) }
}

// No original function body is replaced. In scripted tests only, these two
// explicit libc calls map to actual descriptor objects chosen by the fixture.
// File::metadata still reads the real descriptor. Without a script these call
// the ordinary system calls, with the complete original fixed resolver.
mod libc {
    pub use ::libc::*;
    use std::cell::RefCell;
    use std::ffi::{CStr, CString};
    #[derive(Default)]
    struct Fixture {
        script: Option<Vec<serde_json::Value>>,
        cursor: usize,
        observations: Vec<serde_json::Value>,
    }
    thread_local! { static FIXTURE: RefCell<Fixture> = RefCell::new(Fixture::default()); }
    pub fn begin(value: &serde_json::Value) {
        FIXTURE.with(|cell| {
            *cell.borrow_mut() = Fixture {
                script: value.get("script").map(|v| v.as_array().unwrap().clone()),
                ..Fixture::default()
            };
        });
    }
    pub fn end() -> serde_json::Value {
        FIXTURE.with(|cell| {
            let state = cell.borrow();
            if let Some(script) = &state.script { assert_eq!(state.cursor, script.len()); }
            serde_json::json!({"scripted": state.script.is_some(), "consumed": state.cursor,
                              "effects": state.observations})
        })
    }
    fn take(kind: &str, name: &[u8], flags: Option<i32>) -> Option<serde_json::Value> {
        FIXTURE.with(|cell| {
            let mut state = cell.borrow_mut();
            let index = state.cursor;
            let chosen = state.script.as_ref().map(|script| script[index].clone());
            if let Some(row) = &chosen {
                assert_eq!(row["kind"].as_str(), Some(kind));
                assert_eq!(super::resolution_raw(&row["name"]), name);
                if let Some(flags) = flags {
                    assert_eq!(row["flags"].as_i64(), Some(flags as i64));
                }
                state.cursor += 1;
            }
            chosen
        })
    }
    fn record(kind: &str, name: &[u8], flags: Option<i32>, rc: i64, errno: i32) {
        FIXTURE.with(|cell| cell.borrow_mut().observations.push(serde_json::json!({
            "kind": kind, "name": super::resolution_hex(name), "flags": flags,
            "ok": rc >= 0, "errno": if rc < 0 { errno } else { 0 },
            "extent": if kind == "readlink" && rc >= 0 { Some(rc) } else { None },
        })));
    }
    pub unsafe fn openat(dir: c_int, name: *const c_char, flags: c_int) -> c_int {
        let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
        let item = take("open", bytes, Some(flags));
        let rc = match item {
            None => unsafe { ::libc::openat(dir, name, flags) },
            Some(row) => {
                if let Some(errno) = row["errno"].as_i64() {
                    unsafe { *::libc::__errno_location() = errno.try_into().unwrap(); }
                    -1
                } else {
                    let actual = CString::new(super::resolution_raw(&row["actual"])).unwrap();
                    unsafe { ::libc::open(actual.as_ptr(), flags) }
                }
            }
        };
        let saved = unsafe { *::libc::__errno_location() };
        record("open", bytes, Some(flags), rc as i64, saved);
        unsafe { *::libc::__errno_location() = saved; }
        rc
    }
    pub unsafe fn readlinkat(dir: c_int, name: *const c_char, output: *mut c_char, cap: size_t) -> ssize_t {
        let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
        let item = take("readlink", bytes, None);
        let rc = match item {
            None => unsafe { ::libc::readlinkat(dir, name, output, cap) },
            Some(row) => {
                if let Some(errno) = row["errno"].as_i64() {
                    unsafe { *::libc::__errno_location() = errno.try_into().unwrap(); }
                    -1
                } else {
                    let raw = super::resolution_raw(&row["target"]);
                    let count = raw.len().min(cap);
                    unsafe { std::ptr::copy_nonoverlapping(raw.as_ptr(), output.cast(), count); }
                    count.try_into().unwrap()
                }
            }
        };
        let saved = unsafe { *::libc::__errno_location() };
        record("readlink", bytes, None, rc as i64, saved);
        unsafe { *::libc::__errno_location() = saved; }
        rc
    }
}

pub fn fixture_observe(value: &serde_json::Value) -> serde_json::Value {
    let entry = match value["entry"].as_u64().unwrap() {
        0 => FixedSystemProgram::Shell,
        1 => FixedSystemProgram::Refusal,
        _ => panic!("only the two original fixed entries are fixtures"),
    };
    libc::begin(value);
    let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
    let result: Result<serde_json::Value> = (|| {
        match value["kind"].as_str().unwrap() {
            "resolve" => {
                let (path, components) = fixed_system_resolution(entry)?;
                Ok(serde_json::json!({"path": resolution_hex(path.as_os_str().as_encoded_bytes()),
                    "components": components.iter().map(|part| serde_json::json!({
                        "path": resolution_hex(part.path.as_os_str().as_encoded_bytes()),
                        "stamp": resolution_stamp(&part.stamp),
                        "link": part.link.as_ref().map(|path| resolution_hex(path.as_os_str().as_encoded_bytes()))
                    })).collect::<Vec<_>>() }))
            }
            "verify" => {
                let expected = &value["expected"];
                let components = expected["components"].as_array().unwrap().iter().map(|part| {
                    SystemComponent { path: resolution_path(&part["path"]),
                        stamp: resolution_decode_stamp(&part["stamp"]),
                        link: if part["link"].is_null() { None } else { Some(resolution_path(&part["link"])) } }
                }).collect();
                let target = PinnedFile { path: resolution_path(&expected["path"]),
                    stamp: resolution_decode_stamp(&serde_json::json!([0,0,0,0,0,0,0,0,0,0])),
                    digest: [0; 32], maximum: MAX_SYSTEM_PROGRAM_BYTES,
                    private: false, executable: true, links: entry.links() };
                let pinned = PinnedSystemProgram { entry, components, target };
                pinned.verify_resolution()?;
                Ok(serde_json::Value::Null)
            }
            _ => panic!("unknown resolver fixture operation"),
        }
    })();
    let after = std::fs::read_dir("/proc/self/fd").unwrap().count();
    assert_eq!(before, after, "Original resolver leaked a real descriptor");
    let effects = libc::end();
    match result {
        Ok(value) => serde_json::json!({"ok": true, "value": value, "effects": effects}),
        Err(error) => serde_json::json!({"ok": false, "error": error.to_string(), "effects": effects}),
    }
}
