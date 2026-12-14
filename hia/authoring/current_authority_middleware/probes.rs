// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Current native selection, original HTTP fixture, and concurrent session checks.

use super::*;
use std::future::Future;
use std::task::Poll;

fn context(
	peer: &rmcp::Peer<rmcp::RoleServer>,
	scope: &mcp::runtime::caller_scope::AuthenticatedOperatorScope,
) -> rmcp::service::RequestContext<rmcp::RoleServer> {
	let (mut parts, _) = axum::http::Request::new(()).into_parts();
	parts.extensions.insert(scope.clone());
	let mut context =
		rmcp::service::RequestContext::new(rmcp::model::RequestId::Number(0), peer.clone());
	context.extensions.insert(parts);
	context
}

async fn finish(label: &str, expected_starts: u64, details: Value) -> Result<()> {
	mcp::fixture_shutdown().await?;
	let (starts, owners, uncertain) = mcp::fixture_helper_observation();
	anyhow::ensure!(
		starts == expected_starts,
		"unexpected actual native helper starts"
	);
	anyhow::ensure!(
		owners == 0 && !uncertain,
		"current helper ownership did not close"
	);
	println!(
		"{}",
		json!({"status":"PASS", "stage":label, "actual_native_helper_starts":starts,
			"remaining_original_owners":owners, "uncertain_cleanup":uncertain,
			"pid":std::process::id(), "ppid":unsafe {libc::getppid()},
			"pgid":unsafe {libc::getpgrp()}, "details":details})
	);
	Ok(())
}

async fn concurrent() -> Result<()> {
	use sha2::Digest;
	anyhow::ensure!(
		mcp::fixture_auth_selected() && mcp::fixture_scope_selected(),
		"current owners not selected"
	);
	let temp = tempfile::tempdir()?;
	let path_a = temp.path().join("a.token");
	let path_b = temp.path().join("b.token");
	let token_a = b"0123456789abcdef0123456789abcdef";
	let token_b = b"fedcba9876543210fedcba9876543210";
	private_token(&path_a, token_a)?;
	private_token(&path_b, token_b)?;
	let auth_a = load_http_auth(Some(&path_a))?;
	let auth_b = load_http_auth(Some(&path_b))?;
	for (auth, token) in [(&auth_a, token_a), (&auth_b, token_b)] {
		anyhow::ensure!(
			mcp::runtime::caller_scope::verify_selected_hia_http_token(&auth.token_hash, token)
				.await == Some(true),
			"current native verifier did not authenticate the fixture credential"
		);
	}
	let (transport, _unused_peer) = tokio::io::duplex(4096);
	let mut running =
		rmcp::service::serve_directly::<rmcp::RoleServer, _, _, _, _>(NullServer, transport, None);
	let peer = running.peer().clone();
	let mut observations = Vec::new();
	for different in [false, true] {
		for iteration in 0..16 {
			let binding = mcp::runtime::caller_scope::SessionOwnerBinding::default();
			let left = context(&peer, &auth_a.scope);
			let right = context(
				&peer,
				if different {
					&auth_b.scope
				} else {
					&auth_a.scope
				},
			);
			let before = mcp::fixture_helper_observation().0;
			let mut first = Box::pin(binding.resolve_hia(&left, None));
			std::future::poll_fn(|cx| {
				assert!(
					first.as_mut().poll(cx).is_pending(),
					"first native call did not suspend"
				);
				Poll::Ready(())
			})
			.await;
			// The first suspended future is deliberately not repolled before the
			// second has taken its own None snapshot. No production body or owner
			// is replaced, and both invocations execute the admitted native ELF.
			let mut second = Box::pin(binding.resolve_hia(&right, None));
			let mut second_ready = None;
			std::future::poll_fn(|cx| {
				if let Poll::Ready(value) = second.as_mut().poll(cx) {
					second_ready = Some(value);
				}
				Poll::Ready(())
			})
			.await;
			let (one, two) = match second_ready {
				Some(value) => (first.await, value),
				None => tokio::join!(first, second),
			};
			let native_calls = mcp::fixture_helper_observation().0 - before;
			anyhow::ensure!(
				native_calls == 3,
				"the actual stale-snapshot recheck did not execute once"
			);
			if different {
				anyhow::ensure!(
					one.is_ok() != two.is_ok(),
					"different credentials were both admitted or both refused"
				);
				let denied = one.as_ref().err().or_else(|| two.as_ref().err()).unwrap();
				anyhow::ensure!(
					denied.to_string() == "session credential authority changed; dispatch refused",
					"unexpected current native refusal"
				);
			} else {
				anyhow::ensure!(
					one.is_ok() && two.is_ok(),
					"identical credential continuation was refused"
				);
			}
			let admitted = one.as_ref().ok().or_else(|| two.as_ref().ok()).unwrap();
			let bound = mcp::runtime::caller_scope::fixture_bound(&binding);
			anyhow::ensure!(
				bound == Some((admitted.owner().into(), true)),
				"immutable binding differs from admitted authority"
			);
			let left_owner = mcp::runtime::caller_scope::fixture_owner(&auth_a.scope);
			let right_owner = mcp::runtime::caller_scope::fixture_owner(&auth_b.scope);
			anyhow::ensure!(
				admitted.owner() == left_owner || (different && admitted.owner() == right_owner),
				"admitted owner was not one of the independently verified credentials"
			);
			observations.push(
				json!({"different_credentials":different, "iteration":iteration,
				"first_admitted":one.is_ok(), "second_admitted":two.is_ok(),
				"actual_native_calls":native_calls, "stale_snapshot_rechecked":true,
				"bound_owner_sha256":hex(&sha2::Sha256::digest(admitted.owner().as_bytes()))}),
			);
		}
	}
	running.close().await?;
	finish(
		"concurrent-current-session",
		98,
		json!({"pairs":32, "same_credential_pairs":16, "different_credential_pairs":16,
			"actual_stale_snapshot_rechecks":32, "observations":observations}),
	)
	.await
}

async fn unavailable(scope: bool) -> Result<()> {
	if scope {
		anyhow::ensure!(mcp::fixture_scope_selected(), "scope selection disappeared");
		let (transport, _unused_peer) = tokio::io::duplex(4096);
		let mut running = rmcp::service::serve_directly::<rmcp::RoleServer, _, _, _, _>(
			NullServer, transport, None,
		);
		let peer = running.peer().clone();
		let context = rmcp::service::RequestContext::new(rmcp::model::RequestId::Number(0), peer);
		let binding = mcp::runtime::caller_scope::SessionOwnerBinding::default();
		let fallback = "a".repeat(64);
		anyhow::ensure!(
			binding
				.resolve_hia(&context, Some(&fallback))
				.await
				.is_err(),
			"broken explicitly selected scope silently used Rust"
		);
		anyhow::ensure!(
			mcp::runtime::caller_scope::fixture_bound(&binding).is_none(),
			"broken native scope committed an authority"
		);
		running.close().await?;
	} else {
		use sha2::Digest;
		anyhow::ensure!(mcp::fixture_auth_selected(), "auth selection disappeared");
		let token = b"0123456789abcdef0123456789abcdef";
		let digest: [u8; 32] = sha2::Sha256::digest(token).into();
		anyhow::ensure!(
			mcp::runtime::caller_scope::verify_selected_hia_http_token(&digest, token).await
				== Some(false),
			"broken explicitly selected verifier silently used Rust"
		);
	}
	finish(
		if scope {
			"scope-selected-refusal"
		} else {
			"auth-selected-refusal"
		},
		0,
		json!({"correct_credential_or_fallback_would_succeed_in_rust":true,
			"selected_native_owner_failed_closed":true}),
	)
	.await
}

pub(super) async fn command(args: &[std::ffi::OsString]) -> Result<bool> {
	let [_, name] = args else { return Ok(false) };
	match name.to_str() {
		Some("--current-http-network") => {
			anyhow::ensure!(
				mcp::fixture_auth_selected() && mcp::fixture_scope_selected(),
				"current owners not selected"
			);
			http_middleware_requires_token_denies_origin_and_preserves_scope().await?;
			finish(
				"original-http-middleware-current-native",
				1,
				json!({"original_requests":4,"statuses":[401,401,204,403],
					"original_request_deadline_seconds":5,"original_shutdown_deadline_seconds":5,
					"complete_original_test_body_executed":true}),
			)
			.await?;
		}
		Some("--current-concurrent") => concurrent().await?,
		Some("--auth-unavailable") => unavailable(false).await?,
		Some("--scope-unavailable") => unavailable(true).await?,
		_ => return Ok(false),
	}
	Ok(true)
}
