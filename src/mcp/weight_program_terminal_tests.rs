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

//! Corrupt original durable results after real typed execution; never redispatch.
//! Callers exercise accepted, unavailable and transport-unknown terminal paths.
use super::*;

async fn original_manifest(scope: &Scope, done: &Value) -> (PathBuf, Vec<u8>, Value) {
	let id = done["receipt_id"].as_str().unwrap();
	let path = store::root(&scope.state, false)
		.await
		.unwrap()
		.join(id)
		.join("terminal")
		.join("manifest.json");
	let raw = tokio::fs::read(&path).await.unwrap();
	let manifest = core_json::parse(&raw).unwrap();
	(path, raw, manifest)
}

pub(super) async fn retained_terminal_corruption_is_refused(scope: &Scope, done: &Value) {
	let (path, original, manifest) = original_manifest(scope, done).await;
	let id = done["receipt_id"].as_str().unwrap();
	assert!(manifest["final_checkpoint"].is_object());
	for status in [
		"UNKNOWN_TERMINAL_STATUS",
		"ONE_SHARED_CANDIDATE_READY_FOR_ALL_GATES",
	] {
		let mut changed = manifest.clone();
		changed["status"] = json!(status);
		tokio::fs::write(&path, serde_json::to_vec(&changed).unwrap())
			.await
			.unwrap();
		let error = query_at(scope, id).await.unwrap_err();
		assert_eq!(
			error.to_string(),
			"native program terminal status unsupported"
		);
	}
	let mut changed = manifest.clone();
	changed["final_checkpoint"] = Value::Null;
	tokio::fs::write(&path, serde_json::to_vec(&changed).unwrap())
		.await
		.unwrap();
	let error = query_at(scope, id).await.unwrap_err();
	assert_eq!(
		error.to_string(),
		"native program final artifact does not match terminal classification"
	);
	let mut changed = manifest;
	changed["final_checkpoint"]["sha256"] = json!(core_json::sha(b"fabricated checkpoint"));
	tokio::fs::write(&path, serde_json::to_vec(&changed).unwrap())
		.await
		.unwrap();
	let error = query_at(scope, id).await.unwrap_err();
	assert_eq!(
		error.to_string(),
		"native program retained artifact identity changed"
	);
	tokio::fs::write(&path, &original).await.unwrap();
	let restored = query_at(scope, id).await.unwrap();
	assert_eq!(restored["terminal_sha256"], done["terminal_sha256"]);
	assert_eq!(restored["status"], done["status"]);
}

pub(super) async fn unconfirmed_terminal_rejects_a_fabricated_checkpoint(
	scope: &Scope,
	done: &Value,
) {
	let (path, original, mut manifest) = original_manifest(scope, done).await;
	let id = done["receipt_id"].as_str().unwrap();
	assert_eq!(manifest["status"], "EXECUTION_UNCONFIRMED");
	assert!(manifest["final_checkpoint"].is_null());
	manifest["final_checkpoint"] = manifest["report"].clone();
	tokio::fs::write(&path, serde_json::to_vec(&manifest).unwrap())
		.await
		.unwrap();
	let error = query_at(scope, id).await.unwrap_err();
	assert_eq!(
		error.to_string(),
		"native program final artifact does not match terminal classification"
	);
	tokio::fs::write(&path, &original).await.unwrap();
	let restored = query_at(scope, id).await.unwrap();
	assert_eq!(restored["terminal_sha256"], done["terminal_sha256"]);
	assert!(restored["artifacts"]["final_checkpoint"].is_null());
}
