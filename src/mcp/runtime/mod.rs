// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Hepta Runtime: explicit multi-host execution, durable jobs, PTY sessions,
//! policy enforcement, and read-only host inspection.

#[cfg(any(target_os = "android", all(test, unix)))]
mod android_file_backend;
#[cfg(target_os = "linux")]
pub mod android_scalar;
#[cfg(all(test, target_os = "linux"))]
mod android_scalar_effect_test_support;
pub mod android_scalar_runtime;
pub mod binary;
pub mod caller_scope;
pub mod checkpoint;
pub mod config;
#[cfg(unix)]
mod descriptor_budget;
pub mod documents;
pub mod effect_owner_fence;
pub mod effective_config;
pub mod execution;
mod file_lock;
pub mod health;
pub(crate) mod hia_native_read_installed_success;
pub(crate) mod hia_native_read_release;
pub(crate) mod hia_native_read_sources;
pub(crate) mod hia_native_read_success_contract;
pub(crate) mod hia_release_binding;
pub(crate) mod hia_release_ledger;
pub(crate) mod hia_release_owner;
pub(crate) mod hia_release_selection;
pub(crate) mod hia_release_terminal;
pub(crate) mod hia_release_terminal_profile;
pub(crate) mod hia_worker_installed_success;
pub(crate) mod hia_worker_installed_terminal;
pub mod inspect;
pub mod jobs;
pub mod multi_read;
#[cfg(unix)]
mod namespace_version;
#[cfg(test)]
#[path = "native_storage_selector_tests.rs"]
mod native_storage_selector_tests;
pub mod observation_timing;
pub mod operator;
mod privileged_ledger;
pub mod pty;
pub mod request_async;
pub mod request_audit;
pub mod request_results;
pub mod search_jobs;
pub mod ssh;
pub mod stream;
pub mod terminal;
#[cfg(test)]
mod test_support;

pub use config::{
	init_runtime, runtime_config, HostConfig, Platform, PrivilegedAction, RuntimeConfig,
};
pub use inspect::{hardware_snapshot, network_inspect, privileged_action, service_status};
pub use jobs::{cancel_job, list_jobs, read_job, start_job, status_job, wait_job};
pub use pty::{close_all_ptys, close_pty, list_ptys, read_pty, start_pty, write_pty};

// Private encrypted operation retention key capability.
pub mod operation_crypto;

pub mod operation_async;

/// Startup completes the existing durable store protocol before readiness.
/// No request identity is admitted and no handler runs during preparation.
pub async fn prepare_durable_stores() -> anyhow::Result<()> {
	let root = runtime_config()?.state_dir.clone();
	tokio::task::spawn_blocking(move || {
		request_audit::prepare_at(&root)?;
		request_results::prepare_at(&root)
	})
	.await
	.map_err(|_| anyhow::anyhow!("private runtime store preparation failed"))?
}

/// Stop request-scoped work when an embedding controller retires.
///
/// Freeze both asynchronous admission paths and the observation pool before
/// draining their original owners. Shell children and interactive PTYs belong
/// to this controller; durable host jobs remain queryable after it restarts.
pub async fn shutdown_request_scoped() {
	request_async::freeze_admission();
	ssh::freeze_direct_transport();
	ssh::freeze_observation_pool();
	operation_async::freeze_admission();
	#[cfg(target_os = "macos")]
	crate::mcp::fs::local_read::freeze_admission();
	#[cfg(target_os = "macos")]
	tokio::join!(
		request_async::shutdown(),
		operation_async::shutdown(),
		crate::mcp::fs::local_read::shutdown()
	);
	#[cfg(not(target_os = "macos"))]
	tokio::join!(request_async::shutdown(), operation_async::shutdown());
	android_scalar_runtime::shutdown().await;
	crate::mcp::fs::shell::kill_all_shell_children();
	pty::close_all_ptys().await;
}
