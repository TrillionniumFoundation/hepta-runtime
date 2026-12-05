// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Real confined files, frozen producer outcomes and blocking-owner lifecycle.

use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::{
	atomic::{AtomicBool, Ordering},
	Arc,
};

fn runtime() -> tokio::runtime::Runtime {
	tokio::runtime::Builder::new_multi_thread()
		.worker_threads(2)
		.enable_all()
		.build()
		.unwrap()
}
fn temporary() -> tempfile::TempDir {
	let directory = tempfile::Builder::new()
		.prefix("rea-json-")
		.tempdir()
		.unwrap();
	// The frozen socket case binds this actual pathname. Honor a configured
	// temporary filesystem when its owned child fits the platform's AF_UNIX
	// address; a long runner TMPDIR still uses the original short-path root.
	if std::os::unix::net::SocketAddr::from_pathname(directory.path().join("socket.json")).is_ok() {
		return directory;
	}
	drop(directory);
	tempfile::Builder::new()
		.prefix("rea-json-")
		.tempdir_in("/tmp")
		.unwrap()
}

pub(super) fn establish_distinct_initial_mtime(path: &Path) {
	// These fixtures exercise an observed metadata change. A fast same-size
	// write need not advance filesystem timestamps, so establish and verify a
	// distinct starting mtime explicitly instead of waiting for a clock tick.
	let file = std::fs::File::open(path).unwrap();
	let initial = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_234_567_890);
	assert_ne!(file.metadata().unwrap().modified().unwrap(), initial);
	file.set_modified(initial).unwrap();
	assert_eq!(file.metadata().unwrap().modified().unwrap(), initial);
}

fn reference() -> Value {
	serde_json::from_str(include_str!(
		"../../tests/fixtures/rea_evidence_file/reference-r2.json"
	))
	.unwrap()
}
fn unhex(text: &str) -> Vec<u8> {
	assert_eq!(text.len() % 2, 0);
	(0..text.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
		.collect()
}
fn source_bytes(case: &Value) -> Vec<u8> {
	if let Some(hex) = case.get("hex").and_then(Value::as_str) {
		return unhex(hex);
	}
	match case["name"].as_str().unwrap() {
		"bare-record" => {
			include_bytes!("../../tests/fixtures/rea_evidence_file/bare-record.json").to_vec()
		}
		"canonical-bundle" => {
			include_bytes!("../../tests/fixtures/rea_evidence_file/canonical-bundle.json").to_vec()
		}
		"over-eight-mib" => {
			let generator = &case["generator"];
			let mut bytes = generator["prefix"].as_str().unwrap().as_bytes().to_vec();
			bytes.resize(
				bytes.len() + generator["repeat_count"].as_u64().unwrap() as usize,
				b'x',
			);
			bytes.extend_from_slice(generator["suffix"].as_str().unwrap().as_bytes());
			bytes
		}
		name => panic!("missing source bytes for {name}"),
	}
}
fn bytes_hash(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.into_iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}
struct HashSink(Sha256);
impl io::Write for HashSink {
	fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
		self.0.update(bytes);
		Ok(bytes.len())
	}
	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}
fn json_hash(value: &Value) -> String {
	let mut sink = HashSink(Sha256::new());
	serde_json::to_writer(&mut sink, value).unwrap();
	sink.0
		.finalize()
		.into_iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}
fn load(path: &Path, root: &Path, limits: NativeJsonLimits) -> Result<OwnedJson> {
	runtime().block_on(read_json(
		path.to_string_lossy().into_owned(),
		vec![root.to_owned()],
		CancellationToken::new(),
		(),
		limits,
	))
}

#[test]
fn original_19_file_outcomes_keep_15_exact_cases_and_four_representation_boundaries() {
	let reference = reference();
	assert_eq!(reference["cases"].as_array().unwrap().len(), 19);
	let owned = temporary();
	let mut exact = 0;
	let mut gaps = 0;
	for case in reference["cases"].as_array().unwrap() {
		let name = case["name"].as_str().unwrap();
		let path = owned.path().join(format!("{name}.json"));
		let mut socket = None;
		match case["kind"].as_str().unwrap() {
			"file" => {
				let bytes = source_bytes(case);
				assert_eq!(
					bytes.len() as u64,
					case["bytes"].as_u64().unwrap(),
					"{name}"
				);
				assert_eq!(bytes_hash(&bytes), case["sha256"], "{name}");
				std::fs::write(&path, bytes).unwrap();
			}
			"directory" => std::fs::create_dir(&path).unwrap(),
			"missing" => {}
			"symlink" => symlink(owned.path().join("bare-record.json"), &path).unwrap(),
			"fifo" => {
				use std::os::unix::ffi::OsStrExt;
				let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
				assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
			}
			"socket" => socket = Some(std::os::unix::net::UnixListener::bind(&path).unwrap()),
			kind => panic!("unexpected source kind {kind}"),
		}
		let result = load(&path, owned.path(), NativeJsonLimits::default());
		if name == "unpaired-surrogate" {
			assert!(
				matches!(result, Err(FileReadError::RootString(_))),
				"{result:?}"
			);
			gaps += 1;
			continue;
		}
		if matches!(name, "number-overflow" | "depth-121" | "symlink") {
			assert!(
				matches!(result, Err(FileReadError::NativeProfileGap { .. })),
				"{name}: {result:?}"
			);
			gaps += 1;
			continue;
		}
		let expected = &case["expected"];
		if expected["ok"] == true {
			let parsed = result.unwrap_or_else(|e| panic!("{name}: {e:?}"));
			assert_eq!(parsed.input_bytes, case["bytes"].as_u64().unwrap());
			assert_eq!(parsed.sha256, case["sha256"]);
			assert_eq!(parsed.selected_path, path.to_string_lossy());
			if let Some(text) = expected.get("json_text").and_then(Value::as_str) {
				let original: Value = serde_json::from_str(text).unwrap();
				assert_eq!(parsed.value, original, "{name}");
			} else {
				assert!(
					parsed.input_bytes > 8 * 1024 * 1024,
					"the original threshold is not a file cap"
				);
				assert_eq!(json_hash(&parsed.value), expected["json_sha256"], "{name}");
			}
			for row in expected["object_order"].as_array().unwrap() {
				let actual = parsed
					.object_order
					.keys(row["path"].as_array().unwrap())
					.unwrap();
				assert_eq!(json!(actual), row["keys"], "{name}: {}", row["path"]);
			}
			if matches!(name, "bare-record" | "canonical-bundle") {
				let order = parsed.object_order;
				let resolver = |path: &[Value]| order.keys(path);
				let authenticated =
					super::super::rea_evidence_source::authenticate_file_with_order(
						parsed.value,
						&parsed.selected_path,
						None,
						Some(&resolver),
					)
					.unwrap();
				assert!(authenticated["evidence_id"]
					.as_str()
					.unwrap()
					.starts_with("ev_"));
			}
		} else {
			let error = result.unwrap_err();
			match error {
				FileReadError::File { reason, .. } => {
					assert_eq!(reason.as_str(), expected["typed_error"]["reason"], "{name}")
				}
				FileReadError::InvalidJson {
					message,
					user_message,
				} => {
					assert_eq!(expected["typed_error"]["reason"], "invalid-json", "{name}");
					assert_eq!(
						json!([{ "path":[],"reason":"invalid_format","expected":"JSON","message":message }]),
						expected["typed_error"]["contentIssues"],
						"{name}"
					);
					assert_eq!(
						json!(user_message),
						expected["typed_error"]
							.get("userMessage")
							.cloned()
							.unwrap_or(Value::Null),
						"{name}"
					);
				}
				error => panic!("{name}: unexpected {error:?}"),
			}
		}
		exact += 1;
		drop(socket);
	}
	assert_eq!((exact, gaps), (15, 4));
}

#[test]
fn duplicate_subtrees_and_javascript_property_order_are_exact() {
	let owned = temporary();
	let path = owned.path().join("order.json");
	std::fs::write(&path,br#"{"x":{"old":1},"4294967295":0,"10":0,"2":0,"01":0,"0":0,"x":0,"array":[{"z":1,"a":2,"z":3}]}"#).unwrap();
	let parsed = load(&path, owned.path(), NativeJsonLimits::default()).unwrap();
	assert_eq!(
		parsed.object_order.keys(&[]).unwrap(),
		["0", "2", "10", "x", "4294967295", "01", "array"]
	);
	assert!(parsed.object_order.keys(&[json!("x")]).is_none());
	assert_eq!(
		parsed
			.object_order
			.keys(&[json!("array"), json!(0)])
			.unwrap(),
		["z", "a"]
	);
	assert_eq!(parsed.value["array"][0], json!({"z":3,"a":2}));
}

#[test]
fn scalar_numbers_are_rounded_to_javascript_semantics() {
	let owned = temporary();
	let path = owned.path().join("numbers.json");
	std::fs::write(
		&path,
		b"[1.0,-0,1e0,9007199254740993,9223372036854775807,-9223372036854775809]",
	)
	.unwrap();
	let parsed = load(&path, owned.path(), NativeJsonLimits::default()).unwrap();
	assert_eq!(parsed.value[0].as_u64(), Some(1));
	assert_eq!(parsed.value[1].as_u64(), Some(0));
	assert_eq!(parsed.value[2].as_u64(), Some(1));
	assert_eq!(parsed.value[3].as_u64(), Some(9_007_199_254_740_992));
	assert_eq!(parsed.value[4].as_u64(), Some(9_223_372_036_854_775_808));
	assert_eq!(parsed.value[5].as_i64(), Some(i64::MIN));
}

#[test]
fn utf8_scalar_spans_real_chunk_boundary_and_invalid_sequences_are_rejected() {
	let owned = temporary();
	let path = owned.path().join("boundary.json");
	let mut bytes = b"{\"s\":\"".to_vec();
	bytes.resize(CHUNK - 1, b'x');
	bytes.extend_from_slice("€😀\"}".as_bytes());
	std::fs::write(&path, &bytes).unwrap();
	let parsed = load(&path, owned.path(), NativeJsonLimits::default()).unwrap();
	assert!(parsed.value["s"].as_str().unwrap().ends_with("€😀"));
	for invalid in [
		vec![0xc0, 0x80],
		vec![0xed, 0xa0, 0x80],
		vec![0xf4, 0x90, 0x80, 0x80],
		vec![0xe2, 0x82],
	] {
		let mut bytes = b"\"".to_vec();
		bytes.extend(invalid);
		bytes.push(b'"');
		std::fs::write(&path, bytes).unwrap();
		assert!(
			matches!(load(&path,owned.path(),NativeJsonLimits::default()),Err(FileReadError::InvalidJson{message,..}) if message==UTF8_MESSAGE)
		);
	}
}

#[test]
fn actual_descriptor_fences_reject_writes_growth_truncation_and_name_replacement() {
	for change in ["write", "grow", "truncate", "replace"] {
		let owned = temporary();
		let path = owned.path().join("source.json");
		std::fs::write(&path, b"{\"original\":1}").unwrap();
		establish_distinct_initial_mtime(&path);
		let cancellation = CancellationToken::new();
		let roots = vec![owned.path().to_owned()];
		let (mut file, before) = open_confined(&path, &roots, &cancellation).unwrap();
		match change {
			"write" => std::fs::write(&path, b"{\"original\":2}").unwrap(),
			"grow" => std::fs::write(&path, b"{\"original\":1234}").unwrap(),
			"truncate" => std::fs::write(&path, b"{}").unwrap(),
			"replace" => {
				std::fs::rename(&path, owned.path().join("old.json")).unwrap();
				std::fs::write(&path, b"{\"replacement\":3}").unwrap();
			}
			_ => unreachable!(),
		}
		if change == "replace" {
			use std::os::unix::fs::MetadataExt;
			// Renaming the old inode need not change its descriptor metadata.
			// This case exercises the separate named-source identity fence.
			let named = std::fs::metadata(&path).unwrap();
			assert_ne!(
				(before.dev(), before.ino()),
				(named.dev(), named.ino()),
				"named source replaced"
			);
		} else {
			assert!(
				rea_files::ensure_unchanged(&before, &file.metadata().unwrap()).is_err(),
				"real metadata changed: {change}"
			);
		}
		let result = read_admitted(
			&mut file,
			&before,
			path.to_str().unwrap(),
			&roots,
			&cancellation,
			NativeJsonLimits::default(),
			&mut None,
		);
		assert!(
			matches!(
				close_result(file, result),
				Err(FileReadError::File {
					reason: FileReason::Io,
					..
				})
			),
			"{change}"
		);
	}
}

#[test]
fn native_admission_limits_and_confinement_are_reported_as_native_facts() {
	let owned = temporary();
	let outside = temporary();
	let path = owned.path().join("source.json");
	std::fs::write(&path, b"{\"value\":\"01234567890123456789\"}").unwrap();
	let token = NativeJsonLimits {
		max_token_bytes: 16,
		..Default::default()
	};
	assert!(matches!(
		load(&path, owned.path(), token),
		Err(FileReadError::NativeProfileGap {
			feature: "native-json-token-budget",
			..
		})
	));
	let materialized = NativeJsonLimits {
		max_materialized_bytes: 128,
		..Default::default()
	};
	assert!(matches!(
		load(&path, owned.path(), materialized),
		Err(FileReadError::NativeProfileGap {
			feature: "native-json-materialization-budget",
			..
		})
	));
	assert!(matches!(
		load(&path, outside.path(), NativeJsonLimits::default()),
		Err(FileReadError::NativeProfileGap {
			feature: "controller-workspace-admission",
			..
		})
	));
	symlink(outside.path(), owned.path().join("linked-parent")).unwrap();
	std::fs::write(outside.path().join("secret.json"), b"{}").unwrap();
	assert!(matches!(
		load(
			&owned.path().join("linked-parent/secret.json"),
			owned.path(),
			NativeJsonLimits::default()
		),
		Err(FileReadError::NativeProfileGap {
			feature: "controller-workspace-admission",
			..
		})
	));
}

#[test]
fn cancellation_and_dropped_waiter_keep_the_actual_permit_until_owner_exit() {
	struct Guard {
		permit: Option<tokio::sync::OwnedSemaphorePermit>,
		released: Option<tokio::sync::oneshot::Sender<()>>,
	}
	impl Drop for Guard {
		fn drop(&mut self) {
			drop(self.permit.take());
			if let Some(tx) = self.released.take() {
				let _ = tx.send(());
			}
		}
	}
	runtime().block_on(async {
		let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
		let permit = Arc::clone(&semaphore).acquire_owned().await.unwrap();
		let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
		let (release_tx, release_rx) = std::sync::mpsc::channel();
		let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
		let observed = Arc::new(AtomicBool::new(false));
		let inside = Arc::clone(&observed);
		let task = tokio::spawn(owned_task(
			CancellationToken::new(),
			Guard {
				permit: Some(permit),
				released: Some(finished_tx),
			},
			move |stop| {
				entered_tx.send(()).unwrap();
				release_rx.recv().unwrap();
				inside.store(stop.is_cancelled(), Ordering::SeqCst);
				Err(FileReadError::Cancelled)
			},
		));
		entered_rx.await.unwrap();
		task.abort();
		assert!(task.await.unwrap_err().is_cancelled());
		assert_eq!(
			semaphore.available_permits(),
			0,
			"detached blocking owner still owns admission"
		);
		release_tx.send(()).unwrap();
		tokio::time::timeout(std::time::Duration::from_secs(5), finished_rx)
			.await
			.unwrap()
			.unwrap();
		assert_eq!(semaphore.available_permits(), 1);
		assert!(observed.load(Ordering::SeqCst));
		let stop = CancellationToken::new();
		stop.cancel();
		let empty = temporary();
		assert!(matches!(
			read_json(
				empty
					.path()
					.join("absent.json")
					.to_string_lossy()
					.into_owned(),
				vec![empty.path().into()],
				stop,
				(),
				Default::default()
			)
			.await,
			Err(FileReadError::Cancelled)
		));
	});
}

#[test]
fn file_errno_contract_and_cleanup_facts_are_typed() {
	for (errno, reason) in [
		(libc::ENOENT, FileReason::Missing),
		(libc::ENOTDIR, FileReason::Missing),
		(libc::ENAMETOOLONG, FileReason::PathLimit),
		(libc::EACCES, FileReason::Io),
		(libc::EPERM, FileReason::Io),
	] {
		let error = physical(io::Error::from_raw_os_error(errno));
		assert!(
			matches!(error,FileReadError::File{reason:actual,errno:Some(code)} if actual==reason&&code==errno)
		);
	}
	let owned = temporary();
	let path = owned.path().join("permissions.json");
	std::fs::write(&path, b"{}").unwrap();
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
	if unsafe { libc::geteuid() } != 0 {
		assert!(matches!(
			load(&path, owned.path(), Default::default()),
			Err(FileReadError::File {
				reason: FileReason::Io,
				errno: Some(libc::EACCES)
			})
		));
	}
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
	let long = owned.path().join("x".repeat(256));
	assert!(matches!(
		load(&long, owned.path(), Default::default()),
		Err(FileReadError::File {
			reason: FileReason::PathLimit,
			..
		})
	));
	let error = FileReadError::Cleanup {
		errno: Some(libc::EIO),
		primary: Some(Box::new(FileReadError::Cancelled)),
		native_cleanup_incomplete: true,
	};
	let value = serde_json::to_value(error).unwrap();
	assert_eq!(value["native_cleanup_incomplete"], true);
	assert_eq!(value["primary"]["kind"], "cancelled");
}

#[test]
fn original_alias_paths_preserve_error_spelling_directory_requirement_and_selection() {
	let reference: Value = serde_json::from_str(include_str!(
		"../../tests/fixtures/rea_evidence_file/alias-reference-r1.json"
	))
	.unwrap();
	assert_eq!(reference["cases"].as_array().unwrap().len(), 7);
	let owned = temporary();
	std::fs::write(
		owned.path().join("bare.json"),
		include_bytes!("../../tests/fixtures/rea_evidence_file/bare-record.json"),
	)
	.unwrap();
	std::fs::write(owned.path().join("empty.json"), []).unwrap();
	std::fs::create_dir(owned.path().join("directory")).unwrap();
	for case in reference["cases"].as_array().unwrap() {
		assert_eq!(
			normalized_error_path(case["path"].as_str().unwrap()).unwrap(),
			case["normalized_path"],
			"the exact original error path"
		);
		let name = case["name"].as_str().unwrap();
		let suffix = match name {
			"missing-alias" => "absent.json",
			"empty-alias" => "empty.json",
			"bare-source-alias" | "bare-selector-alias" => "bare.json",
			"file-trailing-slash" => "bare.json//",
			"file-trailing-dot" => "bare.json/.",
			"directory-alias" => "directory//.",
			_ => panic!("unexpected original alias case {name}"),
		};
		let raw = format!("{}//./{suffix}", owned.path().display());
		let actual = runtime().block_on(read_json(
			raw.clone(),
			vec![owned.path().to_owned()],
			CancellationToken::new(),
			(),
			Default::default(),
		));
		if matches!(name, "bare-source-alias" | "bare-selector-alias") {
			let parsed = actual.unwrap();
			assert_eq!(parsed.selected_path, raw, "selector keeps caller spelling");
			if name == "bare-source-alias" {
				assert_eq!(parsed.value["evidence_id"], case["expected"]["evidence_id"]);
			} else {
				let order = parsed.object_order;
				let resolver = |path: &[Value]| order.keys(path);
				let error = super::super::rea_evidence_source::authenticate_file_with_order(
					parsed.value,
					&parsed.selected_path,
					case["evidence_id"].as_str(),
					Some(&resolver),
				)
				.unwrap_err();
				let super::super::rea_evidence_source::SourceError::Selection { message } = error
				else {
					panic!("wrong selector outcome {error:?}");
				};
				assert_eq!(
					message,
					case["expected"]["projected"]["message"]
						.as_str()
						.unwrap()
						.replace(case["path"].as_str().unwrap(), &raw)
				);
			}
		} else {
			match actual.unwrap_err() {
				FileReadError::File { reason, .. } => {
					assert_eq!(
						reason.as_str(),
						case["expected"]["typed_error"]["reason"],
						"{name}"
					);
				}
				FileReadError::InvalidJson {
					message,
					user_message,
				} => {
					assert_eq!(
						json!([{"path":[],"reason":"invalid_format","expected":"JSON","message":message}]),
						case["expected"]["typed_error"]["contentIssues"]
					);
					assert_eq!(user_message, None);
				}
				error => panic!("unexpected alias error {name}: {error:?}"),
			}
		}
	}
	for (raw, normalized) in [
		("/", "/"),
		("///./", "/"),
		("/a//./b/.", "/a/b/"),
		("/a//b///", "/a/b/"),
		("/a/.../b", "/a/.../b"),
	] {
		assert_eq!(normalized_error_path(raw).unwrap(), normalized);
	}
	for raw in ["relative.json", "/a/../b.json", "/a/\0b"] {
		assert!(matches!(
			normalized_error_path(raw),
			Err(FileReadError::NativeProfileGap { .. })
		));
	}
	symlink(
		owned.path().join("bare.json"),
		owned.path().join("link.json"),
	)
	.unwrap();
	for suffix in ["link.json/", "link.json/."] {
		let raw = format!("{}/{}", owned.path().display(), suffix);
		assert!(
			matches!(
				runtime().block_on(read_json(
					raw,
					vec![owned.path().into()],
					CancellationToken::new(),
					(),
					Default::default()
				)),
				Err(FileReadError::NativeProfileGap {
					feature: "controller-workspace-admission",
					..
				})
			),
			"a trailing directory requirement must not follow a symlink"
		);
	}
}

#[test]
fn frozen_eof_reference_errors_match_all_sixteen_inputs() {
	let reference: Value = serde_json::from_str(include_str!(
		"../../tests/fixtures/rea_evidence_file/eof-reference-r1.json"
	))
	.unwrap();
	assert_eq!(
		reference["node_sha256"],
		"94efd062ed066c1a0b332e18249859c905e920eeada5df55d24c99b919629a90"
	);
	let cases = reference["cases"].as_array().unwrap();
	assert_eq!(cases.len(), 16);
	let owned = temporary();
	let mut exact = 0;
	for (index, case) in cases.iter().enumerate() {
		let input = case["input"].as_str().unwrap();
		let expected = case["message"].as_str().unwrap();
		// Reader chunk boundaries cannot change the syntax state or position.
		for split in 0..=input.len() {
			let mut tracker = json_eof::Tracker::new();
			tracker.accept(&input.as_bytes()[..split]);
			tracker.accept(&input.as_bytes()[split..]);
			assert_eq!(tracker.finish().as_deref(), Some(expected), "{input:?}");
		}
		let path = owned.path().join(format!("eof-{index}.json"));
		std::fs::write(&path, input).unwrap();
		let outcome = load(&path, owned.path(), NativeJsonLimits::default());
		match outcome {
			Err(FileReadError::InvalidJson {
				message,
				user_message,
			}) => {
				assert_eq!(message, expected, "{input:?}");
				assert!(user_message.is_none());
			}
			other => panic!("{input:?}: {other:?}"),
		}
		exact += 1;
	}
	assert_eq!(exact, 16);
}

#[test]
fn frozen_syntax_reference_errors_match_across_every_byte_split() {
	let reference: Value = serde_json::from_str(include_str!(
		"../../tests/fixtures/rea_evidence_file/syntax-reference-r1.json"
	))
	.unwrap();
	assert_eq!(reference["node_version"], "v22.23.4");
	assert_eq!(
		reference["node_sha256"],
		"94efd062ed066c1a0b332e18249859c905e920eeada5df55d24c99b919629a90"
	);
	let owned = temporary();
	for (index, case) in reference["cases"].as_array().unwrap().iter().enumerate() {
		let input = unhex(case["input_hex"].as_str().unwrap());
		let expected = case["message"].as_str().unwrap();
		for split in 0..=input.len() {
			let mut tracker = json_eof::Tracker::new();
			tracker.accept(&input[..split]);
			tracker.accept(&input[split..]);
			assert!(!tracker.complete_root_string(), "{}", case["id"]);
			assert_eq!(
				tracker.finish().as_deref(),
				Some(expected),
				"{} split {split}",
				case["id"]
			);
		}
		let path = owned.path().join(format!("syntax-{index}.json"));
		std::fs::write(&path, &input).unwrap();
		match load(&path, owned.path(), NativeJsonLimits::default()) {
			Err(FileReadError::InvalidJson {
				message,
				user_message,
			}) => {
				assert_eq!(message, expected, "{}", case["id"]);
				assert_eq!(user_message, None);
			}
			other => panic!("{}: {other:?}", case["id"]),
		}
	}
}

#[test]
fn syntax_observer_never_substitutes_nested_surrogates_or_non_rust_diagnostic_text() {
	let owned = temporary();
	for (index, input) in [
		r#"{"value":"\uD800"}"#,
		r#"["\uDC00"]"#,
		"1e400",
		"[😀]",
		r#"["😀😀😀",   x😀😀😀]"#,
	]
	.iter()
	.enumerate()
	{
		let path = owned.path().join(format!("representation-{index}.json"));
		std::fs::write(&path, input).unwrap();
		let outcome = load(&path, owned.path(), NativeJsonLimits::default());
		assert!(
			matches!(outcome, Err(FileReadError::NativeProfileGap { .. })),
			"{input:?}: {outcome:?}"
		);
	}
}

#[test]
fn complete_unrepresentable_root_strings_are_typed_rejections_without_a_fake_value() {
	let owned = temporary();
	for (index, input) in [r#""\uD800""#, r#""\udc00""#, " \n\"\\uD800x\" \r\n"]
		.iter()
		.enumerate()
	{
		let path = owned.path().join(format!("root-string-{index}.json"));
		std::fs::write(&path, input).unwrap();
		assert!(
			matches!(
				load(&path, owned.path(), NativeJsonLimits::default()),
				Err(FileReadError::RootString(_))
			),
			"{input:?}"
		);
	}
	let path = owned.path().join("root-string-with-tail.json");
	std::fs::write(&path, r#""\uD800"x"#).unwrap();
	assert!(matches!(
		load(&path, owned.path(), NativeJsonLimits::default()),
		Err(FileReadError::InvalidJson { .. })
	));
}

#[test]
fn syntax_drain_keeps_later_utf8_and_token_refusals() {
	let mut bytes = vec![b' '; CHUNK + 32];
	bytes[0] = b'x';
	bytes.push(0xff);
	let state = Rc::new(RefCell::new(State::new(
		CancellationToken::new(),
		NativeJsonLimits::default(),
		true,
	)));
	let outcome = parse_reader(io::Cursor::new(&bytes), bytes.len() as u64, state);
	assert!(
		matches!(outcome, Err(FileReadError::InvalidJson { message, .. }) if message == UTF8_MESSAGE)
	);
	bytes.pop();
	bytes.extend_from_slice(b"abcdefghijklmnopqrstuvwxyz");
	let limits = NativeJsonLimits {
		max_token_bytes: 16,
		..Default::default()
	};
	let state = Rc::new(RefCell::new(State::new(
		CancellationToken::new(),
		limits,
		true,
	)));
	let outcome = parse_reader(io::Cursor::new(&bytes), bytes.len() as u64, state);
	assert!(matches!(
		outcome,
		Err(FileReadError::NativeProfileGap {
			feature: "native-json-token-budget",
			..
		})
	));
}

struct FailAfterSyntax {
	read_once: bool,
	cancel: Option<CancellationToken>,
}
impl Read for FailAfterSyntax {
	fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
		if !self.read_once {
			self.read_once = true;
			bytes[0] = b'x';
			return Ok(1);
		}
		if let Some(stop) = &self.cancel {
			stop.cancel();
			bytes[0] = b' ';
			Ok(1)
		} else {
			Err(io::Error::from_raw_os_error(libc::EIO))
		}
	}
}

#[test]
fn syntax_drain_keeps_later_cancellation_and_physical_read_failures() {
	for cancelled in [false, true] {
		let stop = CancellationToken::new();
		let state = Rc::new(RefCell::new(State::new(
			stop.clone(),
			NativeJsonLimits::default(),
			true,
		)));
		let reader = FailAfterSyntax {
			read_once: false,
			cancel: cancelled.then_some(stop),
		};
		let outcome = parse_reader(reader, 2, state);
		if cancelled {
			assert!(matches!(outcome, Err(FileReadError::Cancelled)));
		} else {
			assert!(matches!(
				outcome,
				Err(FileReadError::File {
					reason: FileReason::Io,
					errno: Some(libc::EIO)
				})
			));
		}
	}
}

#[test]
fn eof_diagnostics_do_not_change_the_large_file_parser_profile() {
	let input = b"{\"a\":1";
	let state = Rc::new(RefCell::new(State::new(
		CancellationToken::new(),
		NativeJsonLimits::default(),
		false,
	)));
	let outcome = parse_reader(io::Cursor::new(input), input.len() as u64, state);
	assert!(matches!(
		outcome,
		Err(FileReadError::NativeProfileGap {
			feature: "json-diagnostic-or-value-representation",
			..
		})
	));
}

#[test]
fn frozen_remote_syntax_keeps_original_messages_and_root_type_upgrade() {
	let reference: Value = serde_json::from_str(include_str!(
		"../../tests/fixtures/rea_evidence_file/syntax-reference-679ccf.json"
	))
	.unwrap();
	assert_eq!(
		bytes_hash(include_bytes!(
			"../../tests/fixtures/rea_evidence_file/syntax-node22-679ccf-raw.json"
		)),
		reference["source"]["node_raw_sha256"]
	);
	assert_eq!(
		bytes_hash(include_bytes!(
			"../../tests/fixtures/rea_evidence_file/syntax-node22-boundaries-679ccf-raw.json"
		)),
		reference["source"]["boundary_raw_sha256"]
	);
	assert_eq!(
		reference["source"]["node_sha256"],
		"94efd062ed066c1a0b332e18249859c905e920eeada5df55d24c99b919629a90"
	);
	let cases = reference["cases"].as_array().unwrap();
	let original = reference["original_cases"].as_array().unwrap();
	assert_eq!((cases.len(), original.len()), (77, 14));
	let owned = temporary();
	let mut exact = 0;
	let mut gaps = 0;
	let mut root_type_rejections = 0;
	for case in cases.iter().chain(original) {
		let name = case["id"].as_str().unwrap();
		let input = case["input"].as_str().unwrap();
		let expected = case.get("message").and_then(Value::as_str);
		if let Some(digest) = case.get("input_sha256") {
			assert_eq!(
				bytes_hash(input.as_bytes()),
				digest.as_str().unwrap(),
				"{name}"
			);
			assert_eq!(case["json_diagnostic_matches_node"], true, "{name}");
			assert_eq!(
				case["original_mcp_error_code"],
				"evidence_integrity_mismatch"
			);
			assert_eq!(case["original_mcp_error_category"], "execution_failure");
		}
		// The observer sees raw UTF-8 chunks, including every split inside a
		// multibyte scalar. Only its owner authorizes a public diagnostic.
		for split in 0..=input.len() {
			let mut tracker = json_eof::Tracker::new();
			tracker.accept(&input.as_bytes()[..split]);
			tracker.accept(&input.as_bytes()[split..]);
			assert_eq!(
				tracker.finish().as_deref(),
				expected,
				"{name}, split {split}"
			);
		}
		let path = owned.path().join(format!("{name}.json"));
		std::fs::write(&path, input).unwrap();
		let outcome = load(&path, owned.path(), NativeJsonLimits::default());
		// Preserve the remote raw fixture's historical gap label. The union
		// can prove only this complete root string's type; it never decodes
		// or substitutes the unpaired escaped surrogate as a Rust value.
		if name == "node-syntax-34" {
			assert_eq!(case["native_value_profile_gap"], true);
			assert!(
				matches!(outcome, Err(FileReadError::RootString(_))),
				"{name}: {outcome:?}"
			);
			root_type_rejections += 1;
		} else if case["native_value_profile_gap"] == true
			|| case["native_diagnostic_profile_gap"] == true
		{
			assert!(
				matches!(outcome, Err(FileReadError::NativeProfileGap { .. })),
				"{name}: {outcome:?}"
			);
			gaps += 1;
		} else if case["json_parse_ok"] == true {
			assert!(outcome.is_ok(), "{name}: {outcome:?}");
			exact += 1;
		} else {
			match outcome {
				Err(FileReadError::InvalidJson {
					message,
					user_message,
				}) => {
					assert_eq!(Some(message.as_str()), expected, "{name}");
					assert!(user_message.is_none(), "{name}");
				}
				other => panic!("{name}: {other:?}"),
			}
			exact += 1;
		}
	}
	assert_eq!((exact, gaps, root_type_rejections), (86, 4, 1));
}

#[test]
fn syntax_context_survives_reader_boundaries_without_buffering_the_document() {
	let owned = temporary();
	let path = owned.path().join("syntax-context.json");
	let input = format!("{}x{}", " ".repeat(CHUNK + 7), " ".repeat(CHUNK + 19));
	std::fs::write(&path, &input).unwrap();
	let expected = "Unexpected token 'x', ...\"          x         \"... is not valid JSON";
	match load(&path, owned.path(), NativeJsonLimits::default()) {
		Err(FileReadError::InvalidJson { message, .. }) => assert_eq!(message, expected),
		other => panic!("expected complete bounded context: {other:?}"),
	}
	assert!(std::mem::size_of::<json_eof::Tracker>() < 4096);
}

#[test]
fn syntax_drain_keeps_utf8_io_cancellation_and_budget_failures_authoritative() {
	fn state(limits: NativeJsonLimits, stop: CancellationToken) -> Rc<RefCell<State>> {
		Rc::new(RefCell::new(State::new(stop, limits, true)))
	}
	let mut late_utf8 = b"x".to_vec();
	late_utf8.resize(CHUNK, b' ');
	late_utf8.push(0xff);
	let outcome = parse_reader(
		io::Cursor::new(&late_utf8),
		late_utf8.len() as u64,
		state(NativeJsonLimits::default(), CancellationToken::new()),
	);
	assert!(
		matches!(outcome, Err(FileReadError::InvalidJson { message, .. }) if message == UTF8_MESSAGE)
	);

	struct LateFailure {
		input: io::Cursor<Vec<u8>>,
		cancel: Option<CancellationToken>,
	}
	impl Read for LateFailure {
		fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
			let count = self.input.read(out)?;
			if count != 0 {
				return Ok(count);
			}
			if let Some(stop) = &self.cancel {
				stop.cancel();
				Ok(0)
			} else {
				Err(io::Error::from_raw_os_error(libc::EIO))
			}
		}
	}
	for cancel in [false, true] {
		let mut input = b"x".to_vec();
		input.resize(CHUNK, b' ');
		let stop = CancellationToken::new();
		let outcome = parse_reader(
			LateFailure {
				input: io::Cursor::new(input),
				cancel: cancel.then(|| stop.clone()),
			},
			CHUNK as u64,
			state(NativeJsonLimits::default(), stop),
		);
		if cancel {
			assert!(matches!(outcome, Err(FileReadError::Cancelled)));
		} else {
			assert!(matches!(
				outcome,
				Err(FileReadError::File {
					reason: FileReason::Io,
					errno: Some(libc::EIO),
				})
			));
		}
	}

	let mut late_token = b"x".to_vec();
	late_token.resize(CHUNK, b' ');
	late_token.extend_from_slice(b"\"012345678901234567890123456789\"");
	let outcome = parse_reader(
		io::Cursor::new(&late_token),
		late_token.len() as u64,
		state(
			NativeJsonLimits {
				max_token_bytes: 16,
				..Default::default()
			},
			CancellationToken::new(),
		),
	);
	assert!(matches!(
		outcome,
		Err(FileReadError::NativeProfileGap {
			feature: "native-json-token-budget",
			..
		})
	));
}

#[test]
fn partial_unicode_escapes_keep_first_syntax_error_when_serde_reports_eof() {
	let raw = include_bytes!(
		"../../tests/fixtures/rea_evidence_file/partial-unicode-node22-679ccf-raw.json"
	);
	let receipt: Value = serde_json::from_str(include_str!(
		"../../tests/fixtures/rea_evidence_file/partial-unicode-node22-679ccf-receipt.json"
	))
	.unwrap();
	let reference: Value = serde_json::from_slice(raw).unwrap();
	assert_eq!(
		bytes_hash(raw),
		receipt["source"]["raw_sha256"].as_str().unwrap()
	);
	assert_eq!(
		receipt["source"]["raw_byte_length"].as_u64(),
		Some(raw.len() as u64)
	);
	assert_eq!(reference["reference"]["version"], "v22.23.4");
	assert_eq!(
		reference["reference"]["executable_sha256"],
		"94efd062ed066c1a0b332e18249859c905e920eeada5df55d24c99b919629a90"
	);
	let terminal = &receipt["source"]["probe_process_status"];
	assert_eq!(terminal["state"], "succeeded");
	assert_eq!(terminal["exit_code"], 0);
	assert_eq!(terminal["output_complete"], true);
	assert_eq!(terminal["output_durable"], true);
	assert_eq!(terminal["terminal_publication_confirmed"], true);
	assert_eq!(terminal["log_truncated"]["stdout"], false);
	assert_eq!(
		terminal["log_bytes"]["stdout"]["stored"].as_u64(),
		Some(raw.len() as u64)
	);
	assert_eq!(terminal["log_bytes"]["stderr"]["stored"], 0);
	let cases = reference["cases"].as_array().unwrap();
	assert_eq!(cases.len(), 6);
	let owned = temporary();
	let mut eof_cases = 0;
	let mut syntax_cases = 0;
	for case in cases {
		let name = case["id"].as_str().unwrap();
		let input = case["input"].as_str().unwrap();
		let expected = case["message"].as_str().unwrap();
		assert_eq!(case["json_parse_ok"], false, "{name}");
		assert_eq!(case["error_name"], "SyntaxError", "{name}");
		assert_eq!(
			bytes_hash(input.as_bytes()),
			case["input_sha256"].as_str().unwrap(),
			"{name}"
		);
		assert_eq!(
			json!(expected.encode_utf16().collect::<Vec<_>>()),
			case["message_utf16"],
			"{name}"
		);

		// Match the production IoRead backend: it reads four escape bytes
		// before validating hex, so EOF can follow an earlier invalid unit.
		let native_error =
			serde_json::from_reader::<_, Value>(io::Cursor::new(input.as_bytes())).unwrap_err();
		let category = if native_error.is_eof() {
			eof_cases += 1;
			"eof"
		} else {
			assert!(native_error.is_syntax(), "{name}: {native_error}");
			syntax_cases += 1;
			"syntax"
		};
		assert_eq!(case["native_reader_error_category"], category, "{name}");
		for split in 0..=input.len() {
			let mut tracker = json_eof::Tracker::new();
			tracker.accept(&input.as_bytes()[..split]);
			tracker.accept(&input.as_bytes()[split..]);
			assert!(tracker.has_syntax_error(), "{name}, split {split}");
			assert_eq!(
				tracker.finish().as_deref(),
				Some(expected),
				"{name}, split {split}"
			);
		}
		let path = owned.path().join(format!("partial-{name}.json"));
		std::fs::write(&path, input).unwrap();
		match load(&path, owned.path(), NativeJsonLimits::default()) {
			Err(FileReadError::InvalidJson {
				message,
				user_message,
			}) => {
				assert_eq!(message, expected, "{name}");
				assert!(user_message.is_none(), "{name}");
			}
			other => panic!("expected first Node syntax diagnostic for {name}: {other:?}"),
		}
	}
	assert_eq!((eof_cases, syntax_cases), (5, 1));
}

#[test]
fn utf8_slice_scan_never_skips_pending_or_invalid_scalars() {
	for input in [
		b" \t\r\n".as_slice(),
		"\"\u{00e9}\u{1f600}\u{10ffff}\" ".as_bytes(),
	] {
		for split in 0..=input.len() {
			let mut decoder = Utf8::default();
			assert!(decoder.accept_slice(&input[..split]));
			assert!(decoder.accept_slice(&input[split..]));
			assert_eq!(decoder.remaining, 0);
		}
	}
	for input in [
		b"\xc0\x80".as_slice(),
		b"\xed\xa0\x80",
		b"\xf4\x90\x80\x80",
		b"\xe2 ",
		b"\xf0\x9f\x98 ",
		b" \x80",
	] {
		for split in 0..=input.len() {
			let mut decoder = Utf8::default();
			assert!(
				!decoder.accept_slice(&input[..split]) || !decoder.accept_slice(&input[split..]),
				"invalid scalar accepted at split {split}: {input:?}"
			);
		}
	}
	let mut decoder = Utf8::default();
	assert!(decoder.accept_slice(b"\xf0\x9f\x98"));
	assert_eq!(decoder.remaining, 1);
	assert!(!decoder.accept_slice(&[b' '; CHUNK]));
}

#[test]
fn token_padding_keeps_quoted_whitespace_and_non_json_controls_metered() {
	let mut meter = TokenMeter::default();
	assert!(meter.accept_slice(b"tru", 4));
	assert!(meter.accept_slice(b"", 4));
	assert_eq!(meter.count, 3);
	assert!(meter.accept_slice(b" \t\r\n", 4));
	assert_eq!(meter.count, 0);
	assert!(!meter.accept_slice(b"false", 4));

	let mut meter = TokenMeter::default();
	assert!(meter.accept_slice(b"\"", 4));
	assert!(!meter.accept_slice(b"    ", 4));
	assert_eq!(meter.count, 5);
	assert!(meter.quoted);

	let mut meter = TokenMeter::default();
	assert!(meter.accept_slice(b"\"a\\", 8));
	assert!(meter.accept_slice(b"    ", 8));
	assert!(meter.accept_slice(b"\"", 8));
	assert!(!meter.quoted);
	assert_eq!(meter.count, 8);
	assert!(meter.accept_slice(&[b' '; CHUNK], 8));
	assert_eq!(meter.count, 0);
	for control in [b'\x0b', b'\x0c', b'\x1c'] {
		assert!(!TokenMeter::default().accept_slice(&[control], 0));
	}
}

#[test]
fn long_padding_keeps_diagnostics_independent_of_physical_chunk_width() {
	// The one-byte feed keeps every diagnostic transition on the scalar path.
	// Larger feeds exercise bounded context windows around a long padding run,
	// supplementary scalars, number terminators, CR/LF and earlier failures.
	let mut cases = Vec::new();
	for prefix in [
		"",
		"[",
		"[1",
		"{\"\u{1f600}\":1",
		"\"\u{1f600}\"",
		"tru",
		"\"",
		"x",
	] {
		for suffix in ["x", "\r\n", "\r \t\nx", "]"] {
			cases.push(format!("{prefix}{}{suffix}", " \t".repeat(24)));
		}
	}
	cases.push(format!(
		"{}x{}",
		" ".repeat(CHUNK + 7),
		"\t".repeat(CHUNK + 19)
	));
	cases.push(format!(
		"\r{}\n{{\"\u{1f600}\":1{}",
		" ".repeat(CHUNK),
		"\t".repeat(CHUNK)
	));
	for input in cases {
		let mut scalar = json_eof::Tracker::new();
		for byte in input.as_bytes().chunks(1) {
			scalar.accept(byte);
		}
		let expected_root_string = scalar.complete_root_string();
		let expected = scalar.finish();
		for width in [7, 9, 10, 11, 19, 20, CHUNK] {
			let mut tracker = json_eof::Tracker::new();
			for chunk in input.as_bytes().chunks(width) {
				tracker.accept(chunk);
			}
			assert_eq!(tracker.complete_root_string(), expected_root_string);
			assert_eq!(tracker.finish(), expected, "chunk width {width}");
		}
	}
}
