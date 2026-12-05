// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
//! Coalesce only setup of a configured SSH endpoint, never active execution.
use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

type Endpoint = AsyncMutex<()>;
static ENDPOINTS: OnceLock<Mutex<BTreeMap<String, Weak<Endpoint>>>> = OnceLock::new();

pub(super) async fn acquire(
	target: &str,
	deadline: Instant,
	cancel: &CancellationToken,
	stop: &CancellationToken,
) -> Result<OwnedMutexGuard<()>> {
	let endpoint = {
		let mut entries = ENDPOINTS
			.get_or_init(Mutex::default)
			.lock()
			.map_err(|_| anyhow!("SSH endpoint setup registry unavailable"))?;
		entries.retain(|_, value| value.strong_count() != 0);
		if let Some(value) = entries.get(target).and_then(Weak::upgrade) {
			value
		} else {
			let value = Arc::new(AsyncMutex::new(()));
			entries.insert(target.to_owned(), Arc::downgrade(&value));
			value
		}
	};
	let guard = tokio::select! {
		biased;
		_ = cancel.cancelled() => bail!("SSH cancelled before endpoint setup; no command submitted"),
		_ = stop.cancelled() => bail!("SSH stopped before endpoint setup; no command submitted"),
		value = timeout_at(deadline, endpoint.lock_owned()) =>
			value.context("original SSH deadline before endpoint setup; no command submitted")?,
	};
	if cancel.is_cancelled() || stop.is_cancelled() || Instant::now() >= deadline {
		bail!("SSH cancelled or expired before endpoint setup; no command submitted");
	}
	Ok(guard)
}
