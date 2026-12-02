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

//! The actual create-only rename and directory fsync retain their resource owner
//! after their async waiter is cancelled. This is an ownership test, not OS sandbox qualification.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
async fn administrator_state(temp: &tempfile::TempDir) -> PathBuf {
	let path = temp.path().join("administrator-state");
	let mut builder = tokio::fs::DirBuilder::new();
	builder.mode(0o700).create(&path).await.unwrap();
	tokio::fs::canonicalize(path).await.unwrap()
}
struct Probe(Arc<AtomicBool>);
impl Drop for Probe {
	fn drop(&mut self) {
		self.0.store(true, Ordering::SeqCst);
	}
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_waiter_keeps_lease_until_real_commit_and_parent_sync() {
	let temp = tempfile::tempdir().unwrap();
	let state = administrator_state(&temp).await;
	let root = root(&state, true).await.unwrap();
	let dropped = Arc::new(AtomicBool::new(false));
	let lease = lock(&root, Probe(dropped.clone())).await.unwrap();
	let stage = stage(&root).await.unwrap();
	write_private(&stage.join("intent.json"), b"{}")
		.await
		.unwrap();
	let dest = root.join("committed");
	let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
	let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
	let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
	let target = dest.clone();
	let work = tokio::spawn(async move {
		publish_with_checkpoint(&stage, &target, lease, move |phase| {
			if phase == CommitPhase::BeforeRename {
				entered_tx.send(()).unwrap();
				resume_rx.recv().unwrap();
			} else {
				done_tx.send(()).unwrap();
			}
			Ok(())
		})
		.await
	});
	tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(5)).unwrap())
		.await
		.unwrap();
	work.abort();
	assert!(work.await.unwrap_err().is_cancelled());
	assert!(!dropped.load(Ordering::SeqCst));
	assert!(!tokio::fs::try_exists(&dest).await.unwrap());
	resume_tx.send(()).unwrap();
	tokio::task::spawn_blocking(move || done_rx.recv_timeout(Duration::from_secs(5)).unwrap())
		.await
		.unwrap();
	tokio::time::timeout(Duration::from_secs(5), async {
		while !dropped.load(Ordering::SeqCst) {
			tokio::task::yield_now().await;
		}
	})
	.await
	.unwrap();
	assert_eq!(
		tokio::fs::read(dest.join("intent.json")).await.unwrap(),
		b"{}"
	);
}
#[tokio::test]
async fn publication_never_replaces_an_existing_terminal() {
	let temp = tempfile::tempdir().unwrap();
	let state = administrator_state(&temp).await;
	let root = root(&state, true).await.unwrap();
	let lease = lock(&root, ()).await.unwrap();
	let old = stage(&root).await.unwrap();
	write_private(&old.join("record"), b"old").await.unwrap();
	let target = root.join("fixed");
	publish(&old, &target, lease.clone()).await.unwrap();
	let new = stage(&root).await.unwrap();
	write_private(&new.join("record"), b"new").await.unwrap();
	assert!(publish(&new, &target, lease).await.is_err());
	assert_eq!(
		tokio::fs::read(target.join("record")).await.unwrap(),
		b"old"
	);
	assert_eq!(tokio::fs::read(new.join("record")).await.unwrap(), b"new");
}

#[tokio::test]
async fn missing_or_aliased_administrator_state_is_not_created_or_repaired() {
	let temp = tempfile::tempdir().unwrap();
	let missing = temp.path().join("missing-state");
	assert!(root(&missing, true).await.is_err());
	assert!(!tokio::fs::try_exists(&missing).await.unwrap());
	let state = administrator_state(&temp).await;
	let alias = state.join("state-alias");
	std::os::unix::fs::symlink(&state, &alias).unwrap();
	assert!(root(&alias, true).await.is_err());
	assert!(
		!tokio::fs::try_exists(state.join("weight-program-receipts-v1"))
			.await
			.unwrap()
	);
	assert!(tokio::fs::symlink_metadata(&alias)
		.await
		.unwrap()
		.file_type()
		.is_symlink());
}
