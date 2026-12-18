# Current ordinary Runtime ownership

Subject `516ef261f7e1c064db66536582aad6f89b595744`, tree `8df6bf256d9b7a3e31716069c4387e40e6164c95`.

There are **137 ordinary public declarations**, including **12 HIA agent tools**. The frozen target contains **136**, with `hia_slot_status` the additional declaration. **39** have frozen HIA source registrations and **98** do not. Every ordinary entry still uses Rust. Full production replacement is unqualified.

All 137 complete function bodies and every import byte match the retained server; only one `effective_config` description changed. Current direct owner files and embedded Python are rebound to exact Git bytes. This is a direct owner inventory, not a complete transitive semantic graph.

**10** inline Python constants include the previously unlisted `pub(super) PRIVATE_DIRECTORY_CODE`. **32** Rust/source inclusion pairs have **37** occurrences.

## Families

| Family | Declarations |
|---|---:|
| documents | 9 |
| durable_requests | 10 |
| filesystem_and_control | 28 |
| hia_agent | 12 |
| hosts_and_processes | 24 |
| reverse_engineering | 37 |
| weights | 17 |

## Remaining production owners

| Owner | Languages | Responsibility |
|---|---|---|
| mcp_transport_and_sessions | Rust | Ordinary stdio/HTTP rmcp transport, sessions, subscriptions and public 137-handler router remain Rust. |
| caller_authority_and_effect_ownership | Rust | Authenticated caller binding, original effect fences, configuration admission and concurrent production dispatch remain Rust. |
| durable_jobs_requests_audit_and_recovery | Rust, Python | Original launcher/supervisor, persistent records, audit/archive, no-replay recovery and asynchronous state remain their existing owners. |
| filesystem_and_remote_effects | Rust, Python | Shared filesystem locks/cache, remote SSH/SFTP, descriptor effects and PTY lifetimes are not replaced by HIA source registration. |
| hia_worker_selection_and_bridge | Rust, Python | Selected HIA ledger/terminal decisions still use Rust selection and Python capture, transport and original keeper. Legacy Python Worker remains reachable without worker_release. Earlier hosted fixture qualification has a separate exact subject; it does not qualify this whole Worker, install/default routing or cross-boot recovery. Unknown launch or lost original custody cannot release the original lease. |
| documents_and_worksheets | Rust, Python | Document parser and effect workers remain Python behind Rust contracts; source-native component fixtures do not replace these production paths. |
| weights_and_rea_providers | Rust, Python, configured external engines | Rust arithmetic, parsing, provider selection and configured workers remain. The word native in these Rust APIs does not establish HIA language ownership. |
| deployment_and_control_plane | Python | Installed gateway, façade and deployment/recovery control remain Python and require their own complete replacement qualification. |

## Every declaration

| Tool | Family | Frozen registration | Direct implementation sources |
|---|---|---|---|
| `hia_describe` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_artifact` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_read` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_context` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_inspect` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_candidate` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_verify` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_emit` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_evaluate` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_adopt` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_rollback` | hia_agent | yes | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `hia_slot_status` | hia_agent | no | `src/mcp/hia_contract.rs`, `src/mcp/hia_provider.rs`, `src/mcp/hia_worker_release.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/jobs.rs`, `src/mcp/server.rs`, `src/native.rs` |
| `effective_config` | filesystem_and_control | yes | `src/mcp/runtime/effective_config.rs` |
| `usage_stats` | filesystem_and_control | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_audit.rs` |
| `request_archive` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_audit.rs` |
| `request_history` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_audit.rs` |
| `request_status` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_async.rs`, `src/mcp/runtime/request_audit.rs`, `src/mcp/runtime/request_results.rs` |
| `request_result` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_async.rs`, `src/mcp/runtime/request_results.rs` |
| `request_start` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/request_async.rs` |
| `request_cancel` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/request_async.rs` |
| `operation_start` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/operation_async.rs` |
| `operation_status` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/operation_async.rs` |
| `operation_result` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/operation_async.rs` |
| `operation_cancel` | durable_requests | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/operation_async.rs` |
| `view` | filesystem_and_control | yes | `src/mcp/fs/core.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/request_ctx.rs`, `src/mcp/server.rs` |
| `text_editor` | filesystem_and_control | yes | `src/mcp/fs/core.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` |
| `directory_create` | filesystem_and_control | yes | `src/mcp/fs/delta.rs`, `src/mcp/fs/parity_ops.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` |
| `file_move` | filesystem_and_control | yes | `src/mcp/fs/delta.rs`, `src/mcp/fs/parity_ops.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` |
| `text_file_write` | filesystem_and_control | yes | `src/mcp/fs/delta.rs`, `src/mcp/fs/text_file_write.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` |
| `directory_move` | filesystem_and_control | yes | `src/mcp/fs/delta.rs`, `src/mcp/fs/parity_ops.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` |
| `batch_edit` | filesystem_and_control | yes | `src/mcp/fs/core.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` |
| `extract_lines` | filesystem_and_control | yes | `src/mcp/fs/core.rs`, `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` |
| `shell` | hosts_and_processes | no | `src/mcp/fs/delta.rs`, `src/mcp/fs/mod.rs`, `src/mcp/fs/shell.rs`, `src/mcp/request_ctx.rs`, `src/mcp/runtime/config.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/server.rs` |
| `shell_start` | hosts_and_processes | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/operator.rs` |
| `host_processes` | hosts_and_processes | yes | `src/mcp/runtime/operator.rs` |
| `host_signal` | hosts_and_processes | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/operator.rs` |
| `sudo_start` | hosts_and_processes | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/operator.rs` |
| `execution_shadow_admit` | hosts_and_processes | yes | `src/mcp/runtime/execution.rs` |
| `host_list` | hosts_and_processes | yes | `src/mcp/runtime/inspect.rs` |
| `search_start` | filesystem_and_control | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/search_jobs.rs` |
| `search_results` | filesystem_and_control | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/search_jobs.rs` |
| `search_list` | filesystem_and_control | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/search_jobs.rs` |
| `search_stop` | filesystem_and_control | no | `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/search_jobs.rs` |
| `read_multiple_files` | filesystem_and_control | yes | `src/mcp/runtime/multi_read.rs` |
| `host_health` | hosts_and_processes | yes | `src/mcp/runtime/health.rs` |
| `rea_inspect_artifact` | reverse_engineering | no | `src/mcp/rea.rs` |
| `rea_inspect_model` | reverse_engineering | no | `src/mcp/rea_model.rs` |
| `rea_read_model` | reverse_engineering | no | `src/mcp/rea_model.rs` |
| `rea_inspect_web_capture` | reverse_engineering | no | `src/mcp/rea_web.rs` |
| `rea_compare_web_captures` | reverse_engineering | no | `src/mcp/rea_web.rs` |
| `rea_replay_web_entry` | reverse_engineering | no | `src/mcp/rea_web.rs` |
| `rea_inspect_javascript_package` | reverse_engineering | no | `src/mcp/rea_javascript.rs` |
| `rea_inspect_javascript_graph` | reverse_engineering | no | `src/mcp/rea_javascript_graph.rs` |
| `rea_inspect_elf_notes` | reverse_engineering | no | `src/mcp/rea_elf_notes.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/rea_mcp_input.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `rea_inspect_apk_signature_evidence` | reverse_engineering | no | `src/mcp/rea_apk_evidence.rs`, `src/mcp/rea_apk_mcp_input.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `rea_inspect_analysis_view` | reverse_engineering | no | `src/mcp/rea_analysis_view.rs`, `src/mcp/rea_analysis_view_mcp_input.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/runtime/config.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/mod.rs` |
| `rea_import_evidence_bundle` | reverse_engineering | no | `src/mcp/rea_evidence_import.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/rea_mcp_input.rs`, `src/mcp/runtime/config.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/mod.rs` |
| `rea_export_evidence_bundle` | reverse_engineering | no | `src/mcp/fs/text_editing.rs`, `src/mcp/rea_evidence_export.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/rea_mcp_input.rs`, `src/mcp/runtime/config.rs`, `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/mod.rs` |
| `rea_get_evidence_bundle` | reverse_engineering | no | `src/mcp/rea_evidence_session.rs`, `src/mcp/rea_mcp_input.rs` |
| `rea_read_evidence_bundle` | reverse_engineering | no | `src/mcp/rea_evidence_readback.rs`, `src/mcp/rea_evidence_session.rs` |
| `rea_close_evidence_snapshot` | reverse_engineering | no | `src/mcp/rea_evidence_readback.rs` |
| `rea_inspect_source_map` | reverse_engineering | no | `src/mcp/rea_source_map.rs` |
| `rea_evidence_session_checkpoint` | reverse_engineering | no | `src/mcp/rea_evidence_checkpoint.rs`, `src/mcp/rea_evidence_checkpoint_linux.rs`, `src/mcp/rea_evidence_checkpoint_store.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `rea_evidence_session_resume` | reverse_engineering | no | `src/mcp/rea_evidence_checkpoint.rs`, `src/mcp/rea_evidence_checkpoint_linux.rs`, `src/mcp/rea_evidence_session.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `rea_evidence_session_list` | reverse_engineering | no | `src/mcp/rea_evidence_checkpoint.rs`, `src/mcp/rea_evidence_checkpoint_linux.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `rea_model_session_list` | reverse_engineering | no | `src/mcp/rea_model_session.rs`, `src/mcp/runtime/caller_scope.rs` |
| `rea_inspect_application` | reverse_engineering | no | `src/mcp/rea_application.rs` |
| `rea_inspect_apk_signature` | reverse_engineering | no | `src/mcp/rea_apk_signature.rs` |
| `rea_model_session_open` | reverse_engineering | no | `src/mcp/rea_model_session.rs`, `src/mcp/runtime/caller_scope.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `rea_model_session_query` | reverse_engineering | no | `src/mcp/rea_model_session.rs`, `src/mcp/rea_model_session_index.rs`, `src/mcp/runtime/caller_scope.rs` |
| `rea_model_session_read` | reverse_engineering | no | `src/mcp/rea_model_session.rs`, `src/mcp/runtime/caller_scope.rs` |
| `rea_inspect_archive` | reverse_engineering | no | `src/mcp/rea_artifact_zip.rs` |
| `rea_inspect_asar` | reverse_engineering | no | `src/mcp/rea_asar.rs` |
| `rea_read_asar_member` | reverse_engineering | no | `src/mcp/rea_asar.rs`, `src/mcp/rea_asar_parser.rs` |
| `rea_static_profiles` | reverse_engineering | yes | `src/mcp/rea_provider.rs` |
| `rea_static_start` | reverse_engineering | no | `src/mcp/rea_provider.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `rea_static_status` | reverse_engineering | no | `src/mcp/rea_provider.rs` |
| `rea_static_read` | reverse_engineering | no | `src/mcp/rea_provider.rs` |
| `rea_static_cancel` | reverse_engineering | no | `src/mcp/rea_provider.rs` |
| `rea_verify_evidence` | reverse_engineering | no | `src/mcp/rea_evidence.rs` |
| `rea_retain_preview` | reverse_engineering | no | `src/mcp/rea_store.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `rea_read_preview` | reverse_engineering | no | `src/mcp/rea_store.rs` |
| `weight_artifact_patch` | weights | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight_artifact.rs`, `src/mcp/weight_artifact_cohort.rs` |
| `weight_artifact_restore` | weights | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight_artifact.rs`, `src/mcp/weight_artifact_cohort.rs` |
| `weight_cohort_patch` | weights | no | `src/mcp/weight_artifact.rs`, `src/mcp/weight_artifact_cohort.rs` |
| `weight_cohort_restore` | weights | no | `src/mcp/weight_artifact.rs`, `src/mcp/weight_artifact_cohort.rs` |
| `weight_linear_forward` | weights | no | `src/mcp/weight_forward.rs` |
| `weight_linear_ridge_plan` | weights | no | `src/mcp/weight_ridge.rs` |
| `weight_bellman_plan` | weights | yes | `src/mcp/weight_bellman.rs` |
| `weight_continuation_certificate` | weights | no | `src/mcp/weight_certificate.rs` |
| `weight_semantic_replay` | weights | no | `src/mcp/weight_semantic.rs`, `src/mcp/weight_semantic/lib.rs` |
| `weight_semantic_certificate` | weights | no | `src/mcp/weight_semantic_certificate.rs` |
| `weight_guarded_linear_patch` | weights | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight_guard.rs`, `src/mcp/weight_guard_journal.rs` |
| `weight_profiles` | weights | yes | `src/mcp/weight.rs` |
| `weight_open` | weights | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight.rs`, `src/mcp/weight_guard_journal.rs` |
| `weight_call` | weights | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/weight.rs` |
| `weight_status` | weights | no | `src/mcp/weight.rs` |
| `weight_read` | weights | no | `src/mcp/weight.rs` |
| `weight_close` | weights | no | `src/mcp/weight.rs` |
| `process_start` | hosts_and_processes | no | `src/mcp/runtime/jobs.rs` |
| `process_status` | hosts_and_processes | yes | `src/mcp/runtime/jobs.rs` |
| `process_read` | hosts_and_processes | yes | `src/mcp/runtime/jobs.rs` |
| `process_wait` | hosts_and_processes | yes | `src/mcp/runtime/jobs.rs` |
| `process_cancel` | hosts_and_processes | no | `src/mcp/runtime/jobs.rs` |
| `process_list` | hosts_and_processes | yes | `src/mcp/runtime/jobs.rs` |
| `process_list_page` | hosts_and_processes | no | `src/mcp/runtime/jobs.rs` |
| `document_read` | documents | no | `src/mcp/runtime/documents.rs` |
| `image_read` | documents | no | `src/mcp/runtime/documents.rs` |
| `document_write` | documents | no | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `document_edit` | documents | no | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `file_info` | filesystem_and_control | yes | `src/mcp/runtime/binary.rs` |
| `binary_read` | filesystem_and_control | yes | `src/mcp/runtime/binary.rs` |
| `binary_write` | filesystem_and_control | yes | `src/mcp/runtime/binary.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `binary_upload` | filesystem_and_control | yes | `src/mcp/runtime/binary.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `pdf_edit` | documents | no | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `worksheet_edit` | documents | no | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `document_render` | documents | no | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `worksheet_recalculate` | documents | no | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `binary_patch_inode` | filesystem_and_control | yes | `src/mcp/runtime/binary.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `pdf_security` | documents | no | `src/mcp/runtime/documents.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `stream_handoff_prepare` | hosts_and_processes | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/stream.rs` |
| `stream_handoff_status` | hosts_and_processes | no | `src/mcp/runtime/stream.rs` |
| `stream_handoff_read` | hosts_and_processes | no | `src/mcp/runtime/stream.rs` |
| `stream_handoff_write` | hosts_and_processes | no | `src/mcp/runtime/stream.rs` |
| `stream_handoff_close` | hosts_and_processes | no | `src/mcp/runtime/stream.rs` |
| `stream_handoff_list` | hosts_and_processes | no | `src/mcp/runtime/stream.rs` |
| `process_checkpoint` | hosts_and_processes | no | `src/mcp/runtime/checkpoint.rs`, `src/mcp/runtime/effect_owner_fence.rs` |
| `pty_start` | filesystem_and_control | no | `src/mcp/runtime/pty.rs` |
| `pty_read` | filesystem_and_control | no | `src/mcp/runtime/pty.rs` |
| `pty_write` | filesystem_and_control | no | `src/mcp/runtime/pty.rs` |
| `pty_close` | filesystem_and_control | no | `src/mcp/runtime/pty.rs` |
| `pty_list` | filesystem_and_control | no | `src/mcp/runtime/pty.rs` |
| `hardware_snapshot` | filesystem_and_control | no | `src/mcp/runtime/inspect.rs` |
| `service_status` | hosts_and_processes | yes | `src/mcp/runtime/inspect.rs` |
| `network_inspect` | filesystem_and_control | no | `src/mcp/runtime/inspect.rs` |
| `privileged_action` | hosts_and_processes | no | `src/mcp/runtime/effect_owner_fence.rs`, `src/mcp/runtime/inspect.rs` |
| `workdir` | filesystem_and_control | yes | `src/mcp/fs/mod.rs`, `src/mcp/fs/workdir.rs`, `src/mcp/server.rs` |

Complete SHA256, Git blob, byte-count, line, inclusion and whole-server inverse records are in `CURRENT_HANDLER_OWNERS_v2.json`.
