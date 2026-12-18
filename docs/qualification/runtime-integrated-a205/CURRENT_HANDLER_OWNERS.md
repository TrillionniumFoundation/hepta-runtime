# Current Runtime ownership at c8f874c3

This is a source inventory of commit `c8f874c3ed1f1dbbd9978ce5e3273f8a2ef49443` and tree `b1b25b0a41c497f7dabcce6917f1fe5cd4e03262`. It does not execute a target or qualify installation, production activation, complete HIA replacement or removal of the current stack.

## Exact domains

| Domain | Count | Meaning |
|---|---:|---|
| Current Rust `#[tool]` handlers | 137 | All retain the ordinary Rust server entry |
| Current HIA public tool family | 12 | One subset of the 137 handlers |
| Frozen target declarations | 136 | The current target adds `hia_slot_status` |
| Historical migration rows | 125 | Twelve current handlers are absent from the earlier row table |
| Actual selected compact HIA source registry | 39 | Source selectors/build owners only; no production replacement qualification |
| Current handlers without a registered route in that frozen graph | 98 | Includes `hia_slot_status`; its newer explicit profile is separate |
| Qualified complete production HIA handler replacements | 0 | Rust outer dispatch/state remains for all current handlers |

## Remaining production owners

### mcp transport and sessions

Ordinary stdio/HTTP rmcp transport, sessions, subscriptions and public 137-handler router remain Rust.

Sources: `src/main.rs`, `src/mcp/server.rs`.

### caller authority and effect ownership

Authenticated caller binding, original effect fences, configuration admission and concurrent production dispatch remain Rust.

Sources: `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/config.rs`.

### durable jobs requests audit and recovery

Original launcher/supervisor, persistent records, audit/archive, no-replay recovery and asynchronous state remain their existing owners.

Sources: `src/mcp/runtime/jobs.rs`, `src/mcp/runtime/request_async.rs`, `src/mcp/runtime/operation_async.rs`, `src/mcp/runtime/request_audit.rs`, `src/mcp/runtime/request_results.rs`.

### filesystem and remote effects

Shared filesystem locks/cache, remote SSH/SFTP, descriptor effects and PTY lifetimes are not replaced by HIA source registration.

Sources: `src/mcp/fs/core.rs`, `src/mcp/fs/text_editing.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/remote.rs`, `src/mcp/runtime/ssh.rs`, `src/mcp/runtime/binary.rs`, `src/mcp/runtime/pty.rs`.

### hia worker selection and bridge

Selected HIA ledger/terminal policies are reached through Rust selection and Python capture/transport/keeper. Ordinary legacy Python Worker remains reachable when worker_release is absent. The selected sealed Worker positive execution remains blocked by observed EACCES; unknown or cross-boot custody cannot release the original lease.

Sources: `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/hia_release_ledger.rs`, `src/mcp/runtime/hia_release_owner.rs`, `src/mcp/runtime/hia_release_terminal.rs`, `src/mcp/runtime/hia_release_terminal_profile.rs`, `src/mcp/runtime/hia_worker_entry.py`, `src/mcp/runtime/hia_worker_terminal.py`, `src/mcp/runtime/hia_worker_terminal_custody.py`, `src/mcp/runtime/hia_release_ledger_transport.py`.

### documents and worksheets

Document parser and effect workers remain Python behind Rust contracts; source-native component fixtures do not replace these production paths.

Sources: `src/mcp/runtime/documents.rs`, `src/mcp/runtime/document_formats.py`, `src/mcp/runtime/worksheet_calculation.py`, `src/mcp/runtime/pdf_security.py`.

### weights and rea providers

Rust arithmetic, parsing, provider selection and configured workers remain. The word native in these Rust APIs does not establish HIA language ownership.

Sources: `src/mcp/weight.rs`, `src/mcp/weight_guard.rs`, `src/mcp/weight_bellman.rs`, `src/mcp/rea_provider.rs`.

### deployment and control plane

Installed gateway, façade and deployment/recovery control remain Python and require their own complete replacement qualification.

Sources: `deploy/chatgpt_full_operator.py`, `deploy/chatgpt_mcp_bridge.py`.

## Every current handler

The table resolves direct Rust call modules and state owners. Complete body hashes, source hashes, Python inclusions and the original selected HIA registry are in `CURRENT_HANDLER_OWNERS.json`. This is not a complete transitive call graph.

| Handler | Family | Direct current implementation sources | Frozen HIA source route |
|---|---|---|---|
| `hia_describe` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_artifact` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_read` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_context` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_inspect` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_candidate` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_verify` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_emit` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_evaluate` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_adopt` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_rollback` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Registered; qualification remains false |
| `hia_slot_status` | hia_agent | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` | Unregistered |
| `effective_config` | filesystem_and_control | `src/mcp/runtime/effective_config.rs` | Registered; qualification remains false |
| `usage_stats` | filesystem_and_control | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_audit.rs` | Unregistered |
| `request_archive` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_audit.rs` | Unregistered |
| `request_history` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_audit.rs` | Unregistered |
| `request_status` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_async.rs`, `src/mcp/runtime/request_audit.rs`, `src/mcp/runtime/request_results.rs` | Unregistered |
| `request_result` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_async.rs`, `src/mcp/runtime/request_results.rs` | Unregistered |
| `request_start` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/request_async.rs` | Unregistered |
| `request_cancel` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_async.rs` | Unregistered |
| `operation_start` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/operation_async.rs` | Unregistered |
| `operation_status` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/operation_async.rs` | Unregistered |
| `operation_result` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/operation_async.rs` | Unregistered |
| `operation_cancel` | durable_requests | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/operation_async.rs` | Unregistered |
| `view` | filesystem_and_control | `src/mcp/fs/core.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/request_ctx.rs`, `src/mcp/server.rs` | Registered; qualification remains false |
| `text_editor` | filesystem_and_control | `src/mcp/fs/core.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` | Registered; qualification remains false |
| `directory_create` | filesystem_and_control | `src/mcp/fs/delta.rs`, `src/mcp/fs/parity_ops.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` | Registered; qualification remains false |
| `file_move` | filesystem_and_control | `src/mcp/fs/delta.rs`, `src/mcp/fs/parity_ops.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` | Registered; qualification remains false |
| `text_file_write` | filesystem_and_control | `src/mcp/fs/delta.rs`, `src/mcp/fs/text_file_write.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` | Registered; qualification remains false |
| `directory_move` | filesystem_and_control | `src/mcp/fs/delta.rs`, `src/mcp/fs/parity_ops.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` | Registered; qualification remains false |
| `batch_edit` | filesystem_and_control | `src/mcp/fs/core.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` | Registered; qualification remains false |
| `extract_lines` | filesystem_and_control | `src/mcp/fs/core.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` | Registered; qualification remains false |
| `shell` | hosts_and_processes | `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/fs/shell.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/config.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` | Unregistered |
| `shell_start` | hosts_and_processes | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/operator.rs` | Unregistered |
| `host_processes` | hosts_and_processes | `src/mcp/runtime/operator.rs` | Registered; qualification remains false |
| `host_signal` | hosts_and_processes | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/operator.rs` | Unregistered |
| `sudo_start` | hosts_and_processes | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/operator.rs` | Unregistered |
| `execution_shadow_admit` | hosts_and_processes | `src/mcp/runtime/execution.rs` | Registered; qualification remains false |
| `host_list` | hosts_and_processes | `src/mcp/runtime/inspect.rs` | Registered; qualification remains false |
| `search_start` | filesystem_and_control | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/search_jobs.rs` | Unregistered |
| `search_results` | filesystem_and_control | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/search_jobs.rs` | Unregistered |
| `search_list` | filesystem_and_control | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/search_jobs.rs` | Unregistered |
| `search_stop` | filesystem_and_control | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/search_jobs.rs` | Unregistered |
| `read_multiple_files` | filesystem_and_control | `src/mcp/runtime/multi_read.rs` | Registered; qualification remains false |
| `host_health` | hosts_and_processes | `src/mcp/runtime/health.rs` | Registered; qualification remains false |
| `rea_inspect_artifact` | reverse_engineering | `src/mcp/rea.rs` | Unregistered |
| `rea_inspect_model` | reverse_engineering | `src/mcp/rea_model.rs` | Unregistered |
| `rea_read_model` | reverse_engineering | `src/mcp/rea_model.rs` | Unregistered |
| `rea_inspect_web_capture` | reverse_engineering | `src/mcp/rea_web.rs` | Unregistered |
| `rea_compare_web_captures` | reverse_engineering | `src/mcp/rea_web.rs` | Unregistered |
| `rea_replay_web_entry` | reverse_engineering | `src/mcp/rea_web.rs` | Unregistered |
| `rea_inspect_javascript_package` | reverse_engineering | `src/mcp/rea_javascript.rs` | Unregistered |
| `rea_inspect_javascript_graph` | reverse_engineering | `src/mcp/rea_javascript_graph.rs` | Unregistered |
| `rea_inspect_elf_notes` | reverse_engineering | `src/mcp/rea_elf_notes.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/rea_mcp_input.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `rea_inspect_apk_signature_evidence` | reverse_engineering | `src/mcp/rea_apk_evidence.rs`, `src/mcp/rea_apk_mcp_input.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `rea_inspect_analysis_view` | reverse_engineering | `src/mcp/rea_analysis_view.rs`, `src/mcp/rea_analysis_view_mcp_input.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/runtime/config.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/mod.rs` | Unregistered |
| `rea_import_evidence_bundle` | reverse_engineering | `src/mcp/rea_evidence_import.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/rea_mcp_input.rs`, `src/mcp/runtime/config.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/mod.rs` | Unregistered |
| `rea_export_evidence_bundle` | reverse_engineering | `src/mcp/fs/text_editing.rs`, `src/mcp/rea_evidence_export.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/rea_mcp_input.rs`, `src/mcp/runtime/config.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/mod.rs` | Unregistered |
| `rea_get_evidence_bundle` | reverse_engineering | `src/mcp/rea_evidence_session.rs`, `src/mcp/rea_mcp_input.rs` | Unregistered |
| `rea_read_evidence_bundle` | reverse_engineering | `src/mcp/rea_evidence_readback.rs`, `src/mcp/rea_evidence_session.rs` | Unregistered |
| `rea_close_evidence_snapshot` | reverse_engineering | `src/mcp/rea_evidence_readback.rs` | Unregistered |
| `rea_inspect_source_map` | reverse_engineering | `src/mcp/rea_source_map.rs` | Unregistered |
| `rea_evidence_session_checkpoint` | reverse_engineering | `src/mcp/rea_evidence_checkpoint.rs`, `src/mcp/rea_evidence_checkpoint_linux.rs`, `src/mcp/rea_evidence_checkpoint_store.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `rea_evidence_session_resume` | reverse_engineering | `src/mcp/rea_evidence_checkpoint.rs`, `src/mcp/rea_evidence_checkpoint_linux.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `rea_evidence_session_list` | reverse_engineering | `src/mcp/rea_evidence_checkpoint.rs`, `src/mcp/rea_evidence_checkpoint_linux.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `rea_model_session_list` | reverse_engineering | `src/mcp/rea_model_session.rs`, `src/mcp/runtime/caller_scope.rs` | Unregistered |
| `rea_inspect_application` | reverse_engineering | `src/mcp/rea_application.rs` | Unregistered |
| `rea_inspect_apk_signature` | reverse_engineering | `src/mcp/rea_apk_signature.rs` | Unregistered |
| `rea_model_session_open` | reverse_engineering | `src/mcp/rea_model_session.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `rea_model_session_query` | reverse_engineering | `src/mcp/rea_model_session.rs`, `src/mcp/rea_model_session_index.rs`, `src/mcp/runtime/caller_scope.rs` | Unregistered |
| `rea_model_session_read` | reverse_engineering | `src/mcp/rea_model_session.rs`, `src/mcp/runtime/caller_scope.rs` | Unregistered |
| `rea_inspect_archive` | reverse_engineering | `src/mcp/rea_artifact_zip.rs` | Unregistered |
| `rea_inspect_asar` | reverse_engineering | `src/mcp/rea_asar.rs` | Unregistered |
| `rea_read_asar_member` | reverse_engineering | `src/mcp/rea_asar.rs`, `src/mcp/rea_asar_parser.rs` | Unregistered |
| `rea_static_profiles` | reverse_engineering | `src/mcp/rea_provider.rs` | Registered; qualification remains false |
| `rea_static_start` | reverse_engineering | `src/mcp/rea_provider.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `rea_static_status` | reverse_engineering | `src/mcp/rea_provider.rs` | Unregistered |
| `rea_static_read` | reverse_engineering | `src/mcp/rea_provider.rs` | Unregistered |
| `rea_static_cancel` | reverse_engineering | `src/mcp/rea_provider.rs` | Unregistered |
| `rea_verify_evidence` | reverse_engineering | `src/mcp/rea_evidence.rs` | Unregistered |
| `rea_retain_preview` | reverse_engineering | `src/mcp/rea_store.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `rea_read_preview` | reverse_engineering | `src/mcp/rea_store.rs` | Unregistered |
| `weight_artifact_patch` | weights | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight_artifact.rs`, `src/mcp/weight_artifact_cohort.rs` | Unregistered |
| `weight_artifact_restore` | weights | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight_artifact.rs`, `src/mcp/weight_artifact_cohort.rs` | Unregistered |
| `weight_cohort_patch` | weights | `src/mcp/weight_artifact.rs`, `src/mcp/weight_artifact_cohort.rs` | Unregistered |
| `weight_cohort_restore` | weights | `src/mcp/weight_artifact.rs`, `src/mcp/weight_artifact_cohort.rs` | Unregistered |
| `weight_linear_forward` | weights | `src/mcp/weight_forward.rs` | Unregistered |
| `weight_linear_ridge_plan` | weights | `src/mcp/weight_ridge.rs` | Unregistered |
| `weight_bellman_plan` | weights | `src/mcp/weight_bellman.rs` | Registered; qualification remains false |
| `weight_continuation_certificate` | weights | `src/mcp/weight_certificate.rs` | Unregistered |
| `weight_semantic_replay` | weights | `src/mcp/weight_semantic.rs`, `src/mcp/weight_semantic/lib.rs` | Unregistered |
| `weight_semantic_certificate` | weights | `src/mcp/weight_semantic_certificate.rs` | Unregistered |
| `weight_guarded_linear_patch` | weights | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight_guard.rs`, `src/mcp/weight_guard_journal.rs` | Unregistered |
| `weight_profiles` | weights | `src/mcp/weight.rs` | Registered; qualification remains false |
| `weight_open` | weights | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight.rs`, `src/mcp/weight_guard_journal.rs` | Unregistered |
| `weight_call` | weights | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight.rs` | Unregistered |
| `weight_status` | weights | `src/mcp/weight.rs` | Unregistered |
| `weight_read` | weights | `src/mcp/weight.rs` | Unregistered |
| `weight_close` | weights | `src/mcp/weight.rs` | Unregistered |
| `process_start` | hosts_and_processes | `src/mcp/runtime/jobs.rs` | Unregistered |
| `process_status` | hosts_and_processes | `src/mcp/runtime/jobs.rs` | Registered; qualification remains false |
| `process_read` | hosts_and_processes | `src/mcp/runtime/jobs.rs` | Registered; qualification remains false |
| `process_wait` | hosts_and_processes | `src/mcp/runtime/jobs.rs` | Registered; qualification remains false |
| `process_cancel` | hosts_and_processes | `src/mcp/runtime/jobs.rs` | Unregistered |
| `process_list` | hosts_and_processes | `src/mcp/runtime/jobs.rs` | Registered; qualification remains false |
| `process_list_page` | hosts_and_processes | `src/mcp/runtime/jobs.rs` | Unregistered |
| `document_read` | documents | `src/mcp/runtime/documents.rs` | Unregistered |
| `image_read` | documents | `src/mcp/runtime/documents.rs` | Unregistered |
| `document_write` | documents | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `document_edit` | documents | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `file_info` | filesystem_and_control | `src/mcp/runtime/binary.rs` | Registered; qualification remains false |
| `binary_read` | filesystem_and_control | `src/mcp/runtime/binary.rs` | Registered; qualification remains false |
| `binary_write` | filesystem_and_control | `src/mcp/runtime/binary.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Registered; qualification remains false |
| `binary_upload` | filesystem_and_control | `src/mcp/runtime/binary.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Registered; qualification remains false |
| `pdf_edit` | documents | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `worksheet_edit` | documents | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `document_render` | documents | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `worksheet_recalculate` | documents | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `binary_patch_inode` | filesystem_and_control | `src/mcp/runtime/binary.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Registered; qualification remains false |
| `pdf_security` | documents | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `stream_handoff_prepare` | hosts_and_processes | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/stream.rs` | Unregistered |
| `stream_handoff_status` | hosts_and_processes | `src/mcp/runtime/stream.rs` | Unregistered |
| `stream_handoff_read` | hosts_and_processes | `src/mcp/runtime/stream.rs` | Unregistered |
| `stream_handoff_write` | hosts_and_processes | `src/mcp/runtime/stream.rs` | Unregistered |
| `stream_handoff_close` | hosts_and_processes | `src/mcp/runtime/stream.rs` | Unregistered |
| `stream_handoff_list` | hosts_and_processes | `src/mcp/runtime/stream.rs` | Unregistered |
| `process_checkpoint` | hosts_and_processes | `src/mcp/runtime/checkpoint.rs`, `src/mcp/runtime/effect_owner_fence.rs` | Unregistered |
| `pty_start` | filesystem_and_control | `src/mcp/runtime/pty.rs` | Unregistered |
| `pty_read` | filesystem_and_control | `src/mcp/runtime/pty.rs` | Unregistered |
| `pty_write` | filesystem_and_control | `src/mcp/runtime/pty.rs` | Unregistered |
| `pty_close` | filesystem_and_control | `src/mcp/runtime/pty.rs` | Unregistered |
| `pty_list` | filesystem_and_control | `src/mcp/runtime/pty.rs` | Unregistered |
| `hardware_snapshot` | filesystem_and_control | `src/mcp/runtime/inspect.rs` | Unregistered |
| `service_status` | hosts_and_processes | `src/mcp/runtime/inspect.rs` | Registered; qualification remains false |
| `network_inspect` | filesystem_and_control | `src/mcp/runtime/inspect.rs` | Unregistered |
| `privileged_action` | hosts_and_processes | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/inspect.rs` | Unregistered |
| `workdir` | filesystem_and_control | `src/mcp/fs/mod.rs`, `src/mcp/fs/workdir.rs`, `src/mcp/server.rs` | Registered; qualification remains false |

The explicit current service builder remains separate from the frozen source domain. Its files existing in the tree do not make the whole public graph pass source admission. That graph needs its own exact successor source relation and fresh qualification. The original HIA ledger and prospective terminal policy are reached through Rust selection and Python transport/custody; the first hosted sealed Worker execution still failed with EACCES and retained its original bound lease.
