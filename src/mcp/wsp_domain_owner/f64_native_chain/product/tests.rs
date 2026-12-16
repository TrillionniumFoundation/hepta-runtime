// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! New product boundaries only. These tests do not replay the old native-chain
//! qualification and do not claim a native or scientific end-to-end execution.
use super::{artifact, io, profile, store};
use crate::mcp::wsp_model::Request;
use anyhow::Result;
use std::sync::Arc;

fn state() -> store::State {
	store::State {
		schema: "wsp-f64-model-state.v1".into(),
		model_id: "test-model".into(),
		profile_sha256: "11".repeat(32),
		principal_sha256: "22".repeat(32),
		policy_sha256: "33".repeat(32),
		feature_pipeline_sha256: "44".repeat(32),
		numerical_profile_sha256: "55".repeat(32),
		generation: "0".into(),
		revocation: "0".into(),
		phase: "parent".into(),
		transaction: None,
		pins: artifact::Triplet {
			artifact: artifact::Pin::of(b"gzip A"),
			canonical: artifact::Pin::of(b"JSON A"),
			payload: artifact::Pin::of(b"head A"),
		},
	}
}

#[test]
fn model_handle_rejects_stale_generation_owner_policy_and_pipeline() -> Result<()> {
	let old = state();
	let expected = old.handle()?;
	old.require(&expected)?;
	for index in 0..8 {
		let mut changed = old.clone();
		match index {
			0 => changed.generation = "1".into(),
			1 => changed.revocation = "1".into(),
			2 => changed.principal_sha256 = "66".repeat(32),
			3 => changed.policy_sha256 = "66".repeat(32),
			4 => changed.feature_pipeline_sha256 = "66".repeat(32),
			5 => changed.numerical_profile_sha256 = "66".repeat(32),
			6 => changed.profile_sha256 = "66".repeat(32),
			_ => changed.pins.artifact = artifact::Pin::of(b"other container with same head"),
		}
		assert!(changed.require(&expected).is_err(), "case {index}");
	}
	Ok(())
}

#[test]
fn rollback_restores_bytes_without_aba_or_counter_wrap() -> Result<()> {
	let before = state();
	let mut candidate = before.pins.clone();
	candidate.artifact = artifact::Pin::of(b"gzip B");
	let accepted = before.next(&candidate, "same-request", false)?;
	let restored = accepted.next(&before.pins, "same-request", true)?;
	assert_eq!(restored.pins, before.pins);
	assert_eq!(restored.generation, "2");
	assert_eq!(restored.revocation, "1");
	assert!(restored.require(&before.handle()?).is_err());
	assert!(restored.require(&accepted.handle()?).is_err());
	let rejected = before.next(&before.pins, "failed-risk", true)?;
	assert_eq!(
		(rejected.generation.as_str(), rejected.revocation.as_str()),
		("1", "1")
	);
	let mut high = before.clone();
	high.generation = u64::MAX.to_string();
	assert!(high.next(&candidate, "overflow", false).is_err());
	high.generation = "0".into();
	high.revocation = u64::MAX.to_string();
	assert!(high.next(&before.pins, "overflow", true).is_err());
	Ok(())
}

#[tokio::test]
async fn writer_lease_survives_caller_drop_until_transport_guard_release() -> Result<()> {
	let temp = tempfile::tempdir()?;
	let root = temp.path().join("model");
	let caller = Arc::new(io::ModelLease::acquire(&root).await?);
	let transport = Arc::clone(&caller);
	drop(caller);
	assert!(io::ModelLease::acquire(&root).await.is_err());
	drop(transport);
	let next = io::ModelLease::acquire(&root).await?;
	drop(next);
	Ok(())
}

#[tokio::test]
async fn atomic_commit_recovers_both_publication_crash_windows() -> Result<()> {
	let temp = tempfile::tempdir()?;
	let root = temp.path().join("model");
	let _lease = io::ModelLease::acquire(&root).await?;
	let current = root.join("CURRENT.json");
	io::publish(&current, b"A", None).await?;
	// A durable commit record exists; the current pointer still names A.
	io::retain(&root, "apply.commit.json", b"A->B").await?;
	assert_eq!(io::read(&current, 8).await?, b"A");
	io::publish(&current, b"B", Some(b"A")).await?;
	// Simulate restart after rename but before the completion receipt. The same
	// commit finishes idempotently and cannot publish against an unrelated C.
	io::publish(&current, b"B", Some(b"A")).await?;
	assert_eq!(io::read(&current, 8).await?, b"B");
	assert!(io::publish(&current, b"C", Some(b"A")).await.is_err());
	io::retain(&root, "apply.commit.json.done", b"receipt").await?;
	assert!(io::retain(&root, "apply.commit.json", b"different commit")
		.await
		.is_err());
	Ok(())
}

#[tokio::test]
async fn final_spawn_guard_rechecks_current_profile_and_writer_identity() -> Result<()> {
	let temp = tempfile::tempdir()?;
	let root = temp.path().join("model");
	let lease = io::ModelLease::acquire(&root).await?;
	io::retain(&root, "CURRENT.json", b"version A").await?;
	let checks = vec![(root.join("CURRENT.json"), artifact::sha(b"version A"))];
	lease.check(&checks)?;
	io::publish(&root.join("CURRENT.json"), b"version B", Some(b"version A")).await?;
	assert!(lease.check(&checks).is_err());
	Ok(())
}

#[tokio::test]
async fn private_custody_rejects_links_and_permissive_records() -> Result<()> {
	let temp = tempfile::tempdir()?;
	let root = temp.path().join("model");
	let _lease = io::ModelLease::acquire(&root).await?;
	io::retain(&root, "source", b"original").await?;
	tokio::fs::symlink(root.join("source"), root.join("alias")).await?;
	assert!(io::read(&root.join("alias"), 64).await.is_err());
	tokio::fs::hard_link(root.join("source"), root.join("hard")).await?;
	assert!(io::read(&root.join("source"), 64).await.is_err());
	tokio::fs::remove_file(root.join("hard")).await?;
	use std::os::unix::fs::PermissionsExt;
	tokio::fs::set_permissions(root.join("source"), std::fs::Permissions::from_mode(0o644)).await?;
	assert!(io::read(&root.join("source"), 64).await.is_err());
	Ok(())
}

#[test]
fn public_schema_excludes_raw_native_results_and_unversioned_edits() -> Result<()> {
	let good = serde_json::json!({"operation":"inspect", "profile":"registered-model"});
	let _: Request = serde_json::from_value(good)?;
	for request in [
		serde_json::json!({"operation":"inspect", "profile":"registered-model", "native_result":{"return":"1024"}}),
		serde_json::json!({"operation":"apply", "profile":"registered-model", "request_id":"a"}),
		serde_json::json!({"operation":"install_profile", "profile":"registered-model"}),
		serde_json::json!({"operation":"reconcile", "profile":"registered-model", "request_id":"a", "allow_new":true}),
	] {
		assert!(serde_json::from_value::<Request>(request).is_err());
	}
	for bad in ["../outside", "/root", "", "white space", "a.json"] {
		assert!(profile::name(bad).is_err());
	}
	Ok(())
}

#[test]
fn original_request_cannot_be_replaced_while_pending() -> Result<()> {
	let intent = store::Intent {
		schema: "wsp-f64-model-intent.v1".into(),
		request_id: "original".into(),
		operation: "apply".into(),
		expected: state().handle()?,
		plan_sha256: "11".repeat(32),
	};
	super::require_intent(&intent, "original", "apply", Some(&intent.expected))?;
	assert!(super::require_intent(&intent, "new-key", "apply", None).is_err());
	assert!(super::require_intent(&intent, "original", "rollback", None).is_err());
	let mut changed = intent.expected.clone();
	changed.generation = "1".into();
	assert!(super::require_intent(&intent, "original", "apply", Some(&changed)).is_err());
	Ok(())
}

#[tokio::test]
async fn new_model_directory_parent_sync_failure_blocks_writer_admission() -> Result<()> {
	let temp = tempfile::tempdir()?;
	let root = temp.path().join("model");
	let probe = Arc::new(std::sync::Mutex::new(io::SyncProbe {
		fail_once: Some(temp.path().to_owned()),
		calls: Vec::new(),
	}));
	io::SYNC_PROBE
		.scope(Arc::clone(&probe), async {
			assert!(io::ModelLease::acquire(&root).await.is_err());
			assert!(io::exists(&root).await?);
			assert!(!io::exists(&root.join("WRITER.lock")).await?);
			// Retry sees an existing directory, but must repeat both sync operations
			// before issuing a writer lease. This is error injection, not power loss.
			let _lease = io::ModelLease::acquire(&root).await?;
			let calls = probe.lock().expect("test sync trace").calls.clone();
			assert_eq!(
				calls,
				vec![
					root.clone(),
					temp.path().to_owned(),
					root.clone(),
					temp.path().to_owned()
				]
			);
			io::publish(&root.join("CURRENT.json"), b"parent", None).await?;
			Ok::<_, anyhow::Error>(())
		})
		.await
}

#[tokio::test]
async fn existing_model_directory_sync_failure_keeps_current_record_unchanged() -> Result<()> {
	let temp = tempfile::tempdir()?;
	let root = temp.path().join("model");
	{
		let _lease = io::ModelLease::acquire(&root).await?;
		io::publish(&root.join("CURRENT.json"), b"committed parent", None).await?;
	}
	let probe = Arc::new(std::sync::Mutex::new(io::SyncProbe {
		fail_once: Some(root.clone()),
		calls: Vec::new(),
	}));
	io::SYNC_PROBE
		.scope(Arc::clone(&probe), async {
			assert!(io::ModelLease::acquire(&root).await.is_err());
			assert_eq!(
				io::read(&root.join("CURRENT.json"), 64).await?,
				b"committed parent"
			);
			let _lease = io::ModelLease::acquire(&root).await?;
			let calls = probe.lock().expect("test sync trace").calls.clone();
			assert_eq!(
				calls,
				vec![root.clone(), root.clone(), temp.path().to_owned()]
			);
			io::publish(
				&root.join("CURRENT.json"),
				b"committed candidate",
				Some(b"committed parent"),
			)
			.await?;
			Ok::<_, anyhow::Error>(())
		})
		.await
}
