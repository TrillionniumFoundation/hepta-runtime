// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Completion-record integrity controls. No model inputs, Actor, native calls,
//! daemon, process interruption, or production ModelStore are used.
use super::{artifact, io, store};
use anyhow::Result;
use serde_json::json;
use std::path::Path;

fn fixture(operation: &str) -> Result<(store::Intent, store::Commit)> {
	let parent = store::State {
		schema: "wsp-f64-model-state.v1".into(),
		model_id: "completion-test".into(),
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
			artifact: artifact::Pin::of(b"parent gzip"),
			canonical: artifact::Pin::of(b"parent canonical"),
			payload: artifact::Pin::of(b"parent payload"),
		},
	};
	let candidate = artifact::Triplet {
		artifact: artifact::Pin::of(b"candidate gzip"),
		canonical: artifact::Pin::of(b"candidate canonical"),
		payload: artifact::Pin::of(b"candidate payload"),
	};
	let before = if operation == "apply" {
		parent.clone()
	} else {
		parent.next(&candidate, "original-request", false)?
	};
	let restored = operation == "rollback";
	let after = before.next(
		if restored { &parent.pins } else { &candidate },
		"original-request",
		restored,
	)?;
	let intent = store::Intent {
		schema: "wsp-f64-model-intent.v1".into(),
		request_id: "original-request".into(),
		operation: operation.into(),
		expected: before.handle()?,
		plan_sha256: "66".repeat(32),
	};
	let commit = store::Commit {
		schema: "wsp-f64-model-commit.v1".into(),
		request_id: intent.request_id.clone(),
		reason: if restored {
			"verified_native_inverse_and_domain_rollback"
		} else {
			"verified_native_patch_and_retained_risk_pass"
		}
		.into(),
		before,
		after,
		observations: json!({"fixture":true}),
		fresh_model_quality_proved: false,
		production_adoption: false,
	};
	Ok((intent, commit))
}

async fn root() -> Result<(tempfile::TempDir, std::path::PathBuf)> {
	let temp = tempfile::tempdir()?;
	let root = temp.path().join("model");
	io::directory(&root, true).await?;
	Ok((temp, root))
}

async fn retain_request(root: &Path, intent: &store::Intent) -> Result<()> {
	io::retain(
		root,
		&format!("{}.request.json", intent.operation),
		&store::bytes(intent)?,
	)
	.await
}

async fn retain_commit(root: &Path, file: &str, raw: &[u8], done: &[u8]) -> Result<()> {
	io::retain(root, file, raw).await?;
	io::retain(root, &format!("{file}.done"), done).await
}

#[tokio::test]
async fn completion_absent_marker_distinguishes_unstarted_and_pending() -> Result<()> {
	for operation in ["apply", "rollback"] {
		let (_temp, root) = root().await?;
		let file = format!("{operation}.commit.json");
		assert!(matches!(
			store::inspect_completion(&root, &file, None).await?,
			store::Completion::NotStarted
		));
		let (intent, _) = fixture(operation)?;
		retain_request(&root, &intent).await?;
		assert!(matches!(
			store::inspect_completion(&root, &file, Some(&intent)).await?,
			store::Completion::Pending
		));
		assert!(!io::exists(&root.join(format!("{file}.done"))).await?);
	}
	Ok(())
}

#[tokio::test]
async fn completion_matching_marker_binds_both_operations() -> Result<()> {
	for operation in ["apply", "rollback"] {
		let (_temp, root) = root().await?;
		let (intent, commit) = fixture(operation)?;
		let file = format!("{operation}.commit.json");
		let raw = store::bytes(&commit)?;
		let digest = artifact::sha(&raw);
		retain_request(&root, &intent).await?;
		retain_commit(&root, &file, &raw, digest.as_bytes()).await?;
		match store::inspect_completion(&root, &file, Some(&intent)).await? {
			store::Completion::Complete(retained) => {
				assert_eq!(store::bytes(&retained)?, raw);
			}
			_ => panic!("matching completion was not recognized"),
		}
		assert_eq!(io::read(&root.join(&file), 65536).await?, raw);
		assert_eq!(
			io::read(&root.join(format!("{file}.done")), 64).await?,
			digest.as_bytes()
		);
		assert!(!io::exists(&root.join("CURRENT.json")).await?);
	}
	Ok(())
}

#[tokio::test]
async fn completion_corrupt_marker_never_reports_complete() -> Result<()> {
	for operation in ["apply", "rollback"] {
		for bad in [
			b"wsp-two-coordinate-post-publication-obstruction-q2-v1\nThis exact research-only completion marker is deliberately not a commit digest.\n".to_vec(),
			vec![b'0'; 64],
			vec![b'a'; 63],
			vec![b'a'; 65],
		] {
			let (_temp, root) = root().await?;
			let (intent, commit) = fixture(operation)?;
			let file = format!("{operation}.commit.json");
			retain_request(&root, &intent).await?;
			retain_commit(&root, &file, &store::bytes(&commit)?, &bad).await?;
			assert!(
				store::inspect_completion(&root, &file, Some(&intent))
					.await
					.is_err()
			);
			assert_eq!(io::read(&root.join(format!("{file}.done")), 256).await?, bad);
			assert!(!io::exists(&root.join("CURRENT.json")).await?);
		}
	}
	Ok(())
}

#[tokio::test]
async fn completion_marker_requires_original_request_and_commit() -> Result<()> {
	for operation in ["apply", "rollback"] {
		let file = format!("{operation}.commit.json");
		let (intent, commit) = fixture(operation)?;
		let raw = store::bytes(&commit)?;
		let digest = artifact::sha(&raw);
		{
			let (_temp, root) = root().await?;
			retain_commit(&root, &file, &raw, digest.as_bytes()).await?;
			assert!(store::inspect_completion(&root, &file, None).await.is_err());
		}
		{
			let (_temp, root) = root().await?;
			retain_request(&root, &intent).await?;
			io::retain(&root, &format!("{file}.done"), digest.as_bytes()).await?;
			assert!(store::inspect_completion(&root, &file, Some(&intent))
				.await
				.is_err());
		}
	}
	Ok(())
}

#[tokio::test]
async fn completion_rejects_transplanted_request_operation_or_predecessor() -> Result<()> {
	for operation in ["apply", "rollback"] {
		for case in 0..3 {
			let (_temp, root) = root().await?;
			let (mut intent, mut commit) = fixture(operation)?;
			match case {
				0 => commit.request_id = "other-request".into(),
				1 => intent.operation = "other-operation".into(),
				_ => commit.before.generation = "99".into(),
			}
			let file = format!("{operation}.commit.json");
			let raw = store::bytes(&commit)?;
			retain_commit(&root, &file, &raw, artifact::sha(&raw).as_bytes()).await?;
			assert!(
				store::inspect_completion(&root, &file, Some(&intent))
					.await
					.is_err(),
				"case {case}"
			);
		}
	}
	Ok(())
}

#[tokio::test]
async fn completion_rejects_noncanonical_duplicate_and_unknown_commit_records() -> Result<()> {
	for case in 0..3 {
		let (_temp, root) = root().await?;
		let (intent, commit) = fixture("apply")?;
		let raw = match case {
			0 => serde_json::to_vec_pretty(&commit)?,
			1 => {
				let canonical = String::from_utf8(store::bytes(&commit)?)?;
				format!(
					"{{\"schema\":\"wsp-f64-model-commit.v1\",{}",
					&canonical[1..]
				)
				.into_bytes()
			}
			_ => {
				let mut value = serde_json::to_value(&commit)?;
				value["unexpected"] = json!(true);
				store::bytes(&value)?
			}
		};
		retain_request(&root, &intent).await?;
		retain_commit(
			&root,
			"apply.commit.json",
			&raw,
			artifact::sha(&raw).as_bytes(),
		)
		.await?;
		assert!(
			store::inspect_completion(&root, "apply.commit.json", Some(&intent))
				.await
				.is_err(),
			"case {case}"
		);
	}
	Ok(())
}

#[tokio::test]
async fn completion_commit_without_marker_remains_pending_after_publication() -> Result<()> {
	for operation in ["apply", "rollback"] {
		for published in [false, true] {
			let (_temp, root) = root().await?;
			let (intent, commit) = fixture(operation)?;
			let file = format!("{operation}.commit.json");
			retain_request(&root, &intent).await?;
			io::retain(&root, &file, &store::bytes(&commit)?).await?;
			io::retain(
				&root,
				"CURRENT.json",
				&store::bytes(if published {
					&commit.after
				} else {
					&commit.before
				})?,
			)
			.await?;
			assert!(matches!(
				store::inspect_completion(&root, &file, Some(&intent)).await?,
				store::Completion::Pending
			));
			assert!(!io::exists(&root.join(format!("{file}.done"))).await?);
		}
	}
	Ok(())
}

#[tokio::test]
async fn completion_orphan_commit_is_not_reported_as_unstarted() -> Result<()> {
	for operation in ["apply", "rollback"] {
		let (_temp, root) = root().await?;
		let (_, commit) = fixture(operation)?;
		let file = format!("{operation}.commit.json");
		io::retain(&root, &file, &store::bytes(&commit)?).await?;
		assert!(store::inspect_completion(&root, &file, None).await.is_err());
	}
	Ok(())
}

#[tokio::test]
async fn completion_only_accepts_closed_publication_names() -> Result<()> {
	let (_temp, root) = root().await?;
	for file in [
		"../apply.commit.json",
		"other.commit.json",
		"apply.commit.json.done",
	] {
		assert!(store::inspect_completion(&root, file, None).await.is_err());
	}
	Ok(())
}
