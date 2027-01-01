// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owner transfer fences and exact classification of every mutating MCP route.
use super::*;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

struct Fixture {
	temp: tempfile::TempDir,
	root: PathBuf,
	v4_state: PathBuf,
	v11_state: PathBuf,
}
impl Fixture {
	fn new() -> Self {
		let temp = crate::mcp::runtime::test_support::physical_tempdir().unwrap();
		let root = temp.path().join("authority");
		fs::create_dir(&root).unwrap();
		fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
		let v4_state = temp.path().join("v4-state");
		let v11_state = temp.path().join("v11-state");
		for state in [&v4_state, &v11_state] {
			fs::create_dir(state).unwrap();
			fs::set_permissions(state, fs::Permissions::from_mode(0o700)).unwrap();
		}
		let lock = root.join(".owner.lock");
		fs::write(&lock, b"").unwrap();
		fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
		let f = Self {
			temp,
			root,
			v4_state,
			v11_state,
		};
		f.write_state("v4", "admitting", 7);
		f
	}
	fn write_state(&self, owner: &str, phase: &str, epoch: u64) {
		let state = if owner == "v4" {
			&self.v4_state
		} else {
			&self.v11_state
		};
		let record = serde_json::json!({
			"schema": SCHEMA, "owner":owner, "phase":phase,
			"epoch":epoch, "state_root": state.to_str().unwrap(),
			"predecessor_state_root": if owner=="v11" {
				Some(self.v4_state.to_str().unwrap()) } else { None }
		});
		let path = self.root.join(".owner.json");
		let tmp = self.root.join(".owner.json.pending");
		fs::write(&tmp, serde_json::to_vec(&record).unwrap()).unwrap();
		fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).unwrap();
		OpenOptions::new()
			.read(true)
			.open(&tmp)
			.unwrap()
			.sync_all()
			.unwrap();
		fs::rename(tmp, path).unwrap();
		File::open(&self.root).unwrap().sync_all().unwrap();
	}
	fn admit(&self, owner: &str) -> Result<AdmissionPermit> {
		acquire_from_root(
			&self.root,
			owner,
			if owner == "v4" {
				&self.v4_state
			} else {
				&self.v11_state
			},
		)
	}
}
// Read one complete Rust method body, ignoring braces inside comments and
// literals. A following tool's admission must never satisfy this tool's audit.
fn owner_fence_tool_body(source: &str, start: usize) -> &str {
	let bytes = source.as_bytes();
	assert_eq!(bytes[start], b'{');
	let mut at = start;
	let mut depth = 0_usize;
	while at < bytes.len() {
		if bytes[at..].starts_with(b"//") {
			at += source[at..].find('\n').unwrap_or(bytes.len() - at);
			continue;
		}
		if bytes[at..].starts_with(b"/*") {
			let mut comments = 1_usize;
			at += 2;
			while comments > 0 {
				assert!(at + 1 < bytes.len(), "unterminated source comment");
				if bytes[at..].starts_with(b"/*") {
					comments += 1;
					at += 2;
				} else if bytes[at..].starts_with(b"*/") {
					comments -= 1;
					at += 2;
				} else {
					at += 1;
				}
			}
			continue;
		}
		if bytes[at] == b'r' {
			let mut opening = at + 1;
			while bytes.get(opening) == Some(&b'#') {
				opening += 1;
			}
			if bytes.get(opening) == Some(&b'"') {
				let closing = format!("\"{}", "#".repeat(opening - at - 1));
				let end = source[opening + 1..]
					.find(&closing)
					.expect("unterminated raw source literal");
				at = opening + 1 + end + closing.len();
				continue;
			}
		}
		if bytes[at] == b'"' {
			at += 1;
			loop {
				assert!(at < bytes.len(), "unterminated source string");
				match bytes[at] {
					b'\\' => at += 2,
					b'"' => {
						at += 1;
						break;
					}
					_ => at += 1,
				}
			}
			continue;
		}
		if bytes[at] == b'\'' {
			let mut end = at + 1;
			if bytes.get(end) == Some(&b'\\') {
				end += match bytes.get(end + 1) {
					Some(b'x') => 4,
					Some(b'u') => {
						source[end..]
							.find('}')
							.expect("unterminated character escape")
							+ 1
					}
					_ => 2,
				};
			} else if let Some(character) = source[end..].chars().next() {
				end += character.len_utf8();
			}
			// A lifetime has no closing apostrophe after one character.
			if bytes.get(end) == Some(&b'\'') {
				at = end + 1;
				continue;
			}
		}
		match bytes[at] {
			b'{' => depth += 1,
			b'}' => {
				depth -= 1;
				if depth == 0 {
					return &source[start..=at];
				}
			}
			_ => {}
		}
		at += 1;
	}
	panic!("unterminated tool method");
}

#[test]
fn all_mcp_mutating_tools_are_classified_for_owner_fencing() {
	use std::collections::BTreeSet;
	let server_source = include_str!("../server.rs");
	let matcher =
		regex::Regex::new(r"(?s)#\[tool\((.*?)\)\]\s*async fn\s+([a-zA-Z0-9_]+)\s*\(").unwrap();
	let expected: BTreeSet<&str> = [
		"hia_artifact",
		"hia_context",
		"hia_candidate",
		"hia_verify",
		"hia_emit",
		"hia_evaluate",
		"hia_adopt",
		"hia_rollback",
		"hia_scalar_slot",
		"hia_owned_slot",
		"request_start",
		"request_cancel",
		"operation_start",
		"operation_cancel",
		"text_editor",
		"directory_create",
		"file_move",
		"text_file_write",
		"directory_move",
		"batch_edit",
		"extract_lines",
		"shell",
		"shell_start",
		"host_signal",
		"sudo_start",
		"search_start",
		"search_stop",
		"process_start",
		"process_android_scalar_call",
		"process_cancel",
		"process_retire_unobserved",
		"document_write",
		"document_edit",
		"binary_write",
		"binary_upload",
		"pdf_edit",
		"worksheet_edit",
		"document_render",
		"worksheet_recalculate",
		"binary_patch_inode",
		"pdf_security",
		"stream_handoff_prepare",
		"stream_handoff_write",
		"stream_handoff_close",
		"process_checkpoint",
		"pty_start",
		"pty_write",
		"pty_close",
		"privileged_action",
		"rea_inspect_elf_notes",
		"rea_inspect_apk_signature_evidence",
		"rea_inspect_analysis_view",
		"rea_import_evidence_bundle",
		"rea_export_evidence_bundle",
		"rea_close_evidence_snapshot",
		"rea_evidence_session_checkpoint",
		"rea_evidence_session_resume",
		"rea_retain_preview",
		"rea_model_session_open",
		"rea_static_start",
		"rea_static_cancel",
		"weight_artifact_patch",
		"weight_artifact_restore",
		"weight_cohort_patch",
		"weight_cohort_restore",
		"weight_guarded_linear_patch",
		"weight_open",
		"weight_call",
		"weight_close",
		"workdir",
	]
	.into_iter()
	.collect();
	let retained: BTreeSet<&str> = [
		"request_cancel",
		"operation_cancel",
		"search_stop",
		"process_cancel",
		// Resolve an already-owned unknown launch while new effects stay fenced.
		"process_retire_unobserved",
		"pty_write",
		"pty_close",
		"stream_handoff_write",
		"stream_handoff_close",
		"rea_static_cancel",
		// Release already-owned session memory even when new effects are fenced.
		"rea_close_evidence_snapshot",
		"weight_close",
		"workdir",
	]
	.into_iter()
	.collect();
	let direct_native: BTreeSet<&str> = ["process_start", "pty_start"].into_iter().collect();
	// HIA owns no scheduler. Its exact common dispatch chain is audited below
	// through native's guarded, no-relaunch entry and the real jobs fence.
	let hia_native: BTreeSet<&str> = [
		"hia_artifact",
		"hia_context",
		"hia_candidate",
		"hia_verify",
		"hia_emit",
		"hia_evaluate",
		"hia_adopt",
		"hia_rollback",
		"hia_scalar_slot",
		"hia_owned_slot",
	]
	.into_iter()
	.collect();
	let rea_record_effects = [
		(
			"rea_inspect_elf_notes",
			"rea_mcp_input::elf_ordered",
			concat!(
				"Ok(rea_elf_notes::inspect(params,&self.rea_session,",
				"context.ct.clone(),admission).await)"
			),
		),
		(
			"rea_inspect_apk_signature_evidence",
			"rea_apk_mcp_input::validate",
			concat!(
				"Ok(rea_apk_evidence::inspect(params,Arc::clone(&self.rea_session),",
				"context.ct.clone(),admission,).await)"
			),
		),
		(
			"rea_inspect_analysis_view",
			"rea_analysis_view_mcp_input::validate",
			concat!(
				"Ok(rea_analysis_view::inspect(params,inline_order,roots,",
				"Arc::clone(&self.rea_session),context.ct.clone(),admission,).await)"
			),
		),
		(
			"rea_import_evidence_bundle",
			"rea_mcp_input::import_ordered",
			concat!(
				"Ok(rea_evidence_import::import(params,roots,Arc::clone(&self.rea_session),",
				"context.ct.clone(),admission,).await)"
			),
		),
		(
			"rea_export_evidence_bundle",
			"rea_evidence_export::validate",
			concat!(
				"Ok(rea_evidence_export::export(params,snapshot,roots,context.ct.clone(),",
				"admission,Arc::clone(&self.rea_exports),file_lock,).await)"
			),
		),
	];
	let cohort_native: BTreeSet<&str> = ["weight_cohort_patch", "weight_cohort_restore"]
		.into_iter()
		.collect();
	let mut actual = BTreeSet::new();
	for capture in matcher.captures_iter(server_source) {
		if !capture[1].contains("read_only_hint = false") {
			continue;
		}
		let name = capture.get(2).unwrap().as_str();
		actual.insert(name);
		let end = capture.get(0).unwrap().end();
		let start = server_source[end..].find('{').unwrap() + end;
		let body = owner_fence_tool_body(server_source, start);
		if retained.contains(name) {
			assert!(
				!body.contains("effect_owner_fence::admit_new_effect"),
				"{name} is already-owned continuation or local session state"
			);
			if name == "process_retire_unobserved" {
				assert_eq!(
					body.chars()
						.filter(|value| !value.is_ascii_whitespace())
						.collect::<String>(),
					concat!(
						"{runtime::jobs::retire_unobserved_job(params)",
						".await.map_err(|error|error.to_string())}"
					),
					"retirement must keep the original identity and launch-unknown guards"
				);
			}
		} else if hia_native.contains(name) {
			assert_eq!(
				body.chars()
					.filter(|value| !value.is_ascii_whitespace())
					.collect::<String>(),
				format!("{{self.dispatch_hia(\"{name}\",arguments,&context).await}}"),
				"{name} must transfer to the audited native HIA route"
			);
		} else if name == "process_android_scalar_call" {
			assert_android_scalar_dispatch_gate(
				server_source,
				include_str!("android_scalar_runtime.rs"),
				include_str!("android_scalar_runtime_linux.rs"),
			);
		} else if cohort_native.contains(name) {
			assert!(
				body.contains("weight_artifact::cohort::"),
				"{name} must delegate to the retained cohort owner"
			);
		} else if !direct_native.contains(name) {
			assert!(
				body.contains("effect_owner_fence::admit_new_effect"),
				"{name} lacks native new-effect owner admission"
			);
		}
		if let Some(&(_, validation, dispatch)) =
			rea_record_effects.iter().find(|(tool, _, _)| *tool == name)
		{
			let compact: String = body
				.chars()
				.filter(|value| !value.is_ascii_whitespace())
				.collect();
			let validation_at = compact
				.find(validation)
				.expect("missing REA input validation");
			let admission_at = compact
				.find("letadmission=matchruntime::effect_owner_fence::admit_new_effect().await{")
				.expect("missing owned REA admission");
			let dispatch_at = compact
				.find(dispatch)
				.expect("missing exact REA permit transfer");
			assert!(
				validation_at < admission_at && admission_at < dispatch_at,
				"{name} must validate input before admission and admit before execution"
			);
			assert_eq!(
				compact
					.matches("effect_owner_fence::admit_new_effect")
					.count(),
				1,
				"{name} must acquire its admission exactly once"
			);
			let admission = &compact[admission_at..dispatch_at];
			assert!(
				admission.contains("Ok(permit)=>Arc::new(permit),")
					&& admission.contains("Err(error)=>{returnOk("),
				"{name} must own its shared permit and return its tool failure before execution"
			);
			assert!(
				compact.strip_suffix('}').unwrap().ends_with(dispatch),
				"{name} must transfer that permit to its actual awaited executor"
			);
		}
	}
	assert_eq!(
		actual, expected,
		"MCP mutation contract expanded without owner audit"
	);
	// Preserve all 54 existing new-effect routes. Each explicit platform route
	// is independently required and checked against its actual owner dispatcher.
	assert_eq!(
		actual
			.difference(&retained)
			.filter(|name| ![
				"hia_scalar_slot",
				"process_android_scalar_call",
				"hia_owned_slot"
			]
			.contains(&**name))
			.count(),
		54
	);
	assert!(actual.contains("hia_scalar_slot"));
	assert!(actual.contains("hia_owned_slot"));
	assert!(!actual.contains("hia_owned_observe"));
	assert!(actual.contains("process_android_scalar_call"));
	assert!(!actual.contains("process_android_scalar_observe"));
	let cohort = include_str!("../weight_artifact_cohort.rs");
	assert!(cohort.contains("runtime::effect_owner_fence::admit_new_effect().await?"));
	assert_eq!(
		cohort
			.matches("let guards = owner_guards().await?;")
			.count(),
		2
	);
	assert_eq!(
		cohort
			.matches("retained_transaction(guards, operation)")
			.count(),
		2
	);
	let jobs = include_str!("jobs.rs");
	let pty = include_str!("pty.rs");
	assert!(jobs
		.contains("let _owner_admission = super::effect_owner_fence::admit_new_effect().await?;"));
	assert!(pty
		.contains("let _owner_admission = super::effect_owner_fence::admit_new_effect().await?;"));
	assert!(
		pty.contains("require_new_pty_identity"),
		"PTY ingress must reject a predecessor V4 idempotency replay"
	);
}
fn owner_fence_named_body<'a>(source: &'a str, function: &str) -> &'a str {
	let start = source
		.find(&format!("fn {function}"))
		.expect("audited function missing");
	let body = source[start..].find('{').unwrap() + start;
	owner_fence_tool_body(source, body)
}

fn compact_owner_body(source: &str, function: &str) -> String {
	owner_fence_named_body(source, function)
		.chars()
		.filter(|value| !value.is_ascii_whitespace())
		.collect()
}

// Both terminal outcomes remain observations of the original selected owner.
// Historical contracts must never gain the private consumer's authority.
// Follow generic forwarding into the original v1 authority and policy.
// A same-named method in another implementation cannot satisfy this audit.
fn owner_fence_impl_body<'a>(source: &'a str, implementation: &str) -> &'a str {
	let header = format!("impl {implementation} {{");
	assert_eq!(source.matches(&header).count(), 1);
	let start = source.find(&header).unwrap() + header.len() - 1;
	owner_fence_tool_body(source, start)
}

fn assert_android_scalar_dispatch_gate(server: &str, frontend: &str, resident: &str) {
	for (tool, function) in [
		("process_android_scalar_call(", "call"),
		("process_android_scalar_observe(", "observe"),
	] {
		let body = compact_owner_body(server, tool);
		let binding =
			"letscope=self.owner_binding.resolve(&context,self.search_owner.as_ref().as_deref())";
		let dispatch = format!(
			"letresult=runtime::android_scalar_runtime::{function}(params,scope.owner(),context.ct.clone()).await;"
		);
		assert_eq!(body.matches(binding).count(), 1);
		assert_eq!(body.matches(&dispatch).count(), 1);
		let bound = body.find(binding).unwrap();
		let called = body.find(&dispatch).unwrap();
		assert!(bound < called);
		assert_eq!(
			&body[bound..called],
			[binding, ".map_err(|_|{ErrorData::internal_error(\"Androidoperatorauthorityunavailable\",None)})?;"].concat()
		);
		assert_eq!(body.matches("letscope=").count(), 1);
		assert_eq!(body.matches("runtime::android_scalar_runtime::").count(), 1);
		assert!(body.contains("result.and_then(|response|response.finish_mcp(hia_contract::wire))"));
		assert!(body.contains("\"retry_action\":\"observe_original\""));
	}
	assert_eq!(
		compact_owner_body(frontend, "call("),
		concat!(
			"{lettimeout=params.observation_timeout_seconds;",
			"letrequest=serde_json::json!({\"action\":\"call_once\",\"call\":{",
			"\"request_key\":params.request_key,\"installation_sha256\":params.installation_sha256,",
			"\"arguments\":params.arguments,\"timeout_ms\":params.timeout_ms}});",
			"dispatch(request,timeout,scope,cancelled,false).await}"
		)
	);
	assert_eq!(
		compact_owner_body(frontend, "observe("),
		concat!(
			"{lettimeout=params.observation_timeout_seconds;",
			"dispatch(serde_json::json!({\"action\":\"observe_original\",\"original\":params.original}),",
			"timeout,scope,cancelled,true,).await}"
		)
	);
	let frontend_dispatch = compact_owner_body(frontend, "dispatch(");
	assert_eq!(
		frontend_dispatch.matches(
			"linux::dispatch(raw,scope.to_owned(),deadline,cancelled.clone(),observation_only,).await?"
		).count(),
		1
	);
	let dispatch = compact_owner_body(resident, "dispatch(");
	assert_eq!(
		dispatch,
		concat!(
			"{letresident=RESIDENT.get().context(\"Androidresidentisnotexplicitlyadmitted\")?;",
			"resident.request(raw,scope,deadline,cancelled,observation_only).await}"
		)
	);
	let request = compact_owner_body(owner_fence_impl_body(resident, "Resident"), "request(");
	let gate = request
		.find("letadmission=ifobservation_only{None}else{")
		.unwrap();
	let admit = request
		.find("permit=effect_owner_fence::admit_new_effect()=>permit?,")
		.unwrap();
	let queue = request
		.find("self.sender.try_send(Work{admission,raw,scope,deadline,reply,state,})")
		.unwrap();
	assert!(gate < admit && admit < queue);
	assert_eq!(
		request
			.matches("effect_owner_fence::admit_new_effect()")
			.count(),
		1
	);
	assert!(request[gate..queue].contains("Some(Arc::new(permit))"));
	assert!(request[gate..queue].contains("cancelled.cancelled()"));
	assert!(request[gate..queue].contains("tokio::time::sleep_until(deadline.into())"));
	assert!(!request[gate..queue].contains("deadline="));
}

#[test]
fn android_scalar_dispatch_source_gate_rejects_owner_or_admission_bypass() {
	let server = include_str!("../server.rs");
	let frontend = include_str!("android_scalar_runtime.rs");
	let resident = include_str!("android_scalar_runtime_linux.rs");
	assert_android_scalar_dispatch_gate(server, frontend, resident);
	let changed = server.replace("scope.owner()", "\"replaced-owner\"");
	assert_ne!(changed, server);
	assert!(std::panic::catch_unwind(|| {
		assert_android_scalar_dispatch_gate(&changed, frontend, resident)
	})
	.is_err());
	let changed = frontend.replace(
		"dispatch(request, timeout, scope, cancelled, false).await",
		"dispatch(request, timeout, scope, cancelled, true).await",
	);
	assert_ne!(changed, frontend);
	assert!(std::panic::catch_unwind(|| {
		assert_android_scalar_dispatch_gate(server, &changed, resident)
	})
	.is_err());
	let changed = resident.replace(
		"effect_owner_fence::admit_new_effect()",
		"caller_selected_admission()",
	);
	assert_ne!(changed, resident);
	assert!(std::panic::catch_unwind(|| {
		assert_android_scalar_dispatch_gate(server, frontend, &changed)
	})
	.is_err());
}

fn assert_original_hia_legacy_binding_gate(binding_source: &str) {
	let legacy = owner_fence_impl_body(binding_source, "OriginalReleaseOwner for FrozenOwner");
	for (function, body) in [
		("version(", "{ReleaseVersion::LegacyV1}"),
		("validate_current(", "{self.validate()}"),
		("owner_key(", "{&self.owner_key}"),
		("job_id(", "{&self.job_id}"),
		("authority(", "{&self.authority}"),
		("params(", "{&self.prepared.params}"),
		("terminal(", "{self.terminal.as_ref()}"),
		(
			"observe_current_authority(",
			"{self.observe(&self.tool,&self.transport_arguments,config)}",
		),
	] {
		assert_eq!(compact_owner_body(legacy, function), body, "{function}");
	}
	assert_eq!(
		compact_owner_body(legacy, "validate_observation_policy("),
		concat!(
			"{letmutoriginal=config.clone();",
			"original.hia_worker=Some(self.prepared.profile.clone());",
			"original.hia_native_read=None;",
			"self.ledger.validate_admission_policy(&original)?;",
			"ifterminal{self.terminal.as_ref().context(\"originalterminalselectionisabsent\")?",
			".validate_admission_policy(&original,&self.prepared.profile,&self.ledger)?;}",
			"Ok(())}"
		),
		"v1 bookkeeping must validate the original ledger and selected terminal policy",
	);
}

fn assert_original_hia_terminal_owner_gate(
	jobs_source: &str,
	binding_source: &str,
	ledger_source: &str,
) {
	assert_original_hia_legacy_binding_gate(binding_source);
	let terminal = compact_owner_body(
		jobs_source,
		"consume_hia_release_terminal<O: OriginalReleaseOwner>(",
	);
	let authority = terminal
		.find("owner.observe_current_authority(config)?;")
		.unwrap();
	let route = terminal
		.find("letroute=super::hia_release_terminal_profile::terminal_route(")
		.unwrap();
	assert!(terminal.contains(concat!(
		"terminal_route(owner.version(),",
		"owner.terminal().map(|terminal|terminal.selection.profile),prospective_failure,)?;",
		"letneeds_custody=route!=super::hia_release_terminal_profile::TerminalRoute::Normal;",
		"owner.validate_observation_policy(config,needs_custody)?;"
	)));
	let policy = terminal
		.find("owner.validate_observation_policy(config,needs_custody)?;")
		.unwrap();
	let custody = terminal.find("run_start_io((guard,lock),move||{").unwrap();
	let owner_bytes = terminal
		.find("letowner_sha256=held.retained_original_sha256(&owner)?;")
		.unwrap();
	let original_record = terminal
		.find("find_idempotent(&owner.authority().host,owner.owner_key())?")
		.unwrap();
	let normal = terminal
		.find("super::hia_release_terminal::invoke(")
		.unwrap();
	let selected = terminal
		.find("super::hia_release_terminal_profile::invoke(")
		.unwrap();
	assert!(authority < route && route < policy && policy < custody);
	assert!(custody < owner_bytes && owner_bytes < original_record);
	assert!(original_record < selected && original_record < normal);
	for invocation in [
		"super::hia_release_terminal::invoke(",
		"super::hia_release_terminal_profile::invoke(",
	] {
		assert_eq!(terminal.matches(invocation).count(), 1);
	}
	assert!(terminal
		.contains("ifneeds_custody{handle.block_on(super::hia_release_terminal_profile::invoke("));
	assert!(terminal.contains(
		"letparams=owner.params();letdigest=request_digest(params)?;check_binding(&record)?;"
	));
	for binding in [
		"record.id!=owner.job_id()",
		"record.host!=owner.authority().host",
		"record.ssh_target!=owner.authority().ssh_target",
		"record.execution_mode!=owner.authority().execution_mode",
		"record.system_jobctl",
		"record.manager_scope!=owner.manager_scope()",
		"record.idempotency_key.as_deref()!=Some(owner.owner_key())",
		"!matches_request(&record,&digest)?",
		"record.executable!=params.executable",
		"record.args!=params.args",
	] {
		assert!(
			terminal.contains(binding),
			"original native binding absent: {binding}"
		);
	}
	assert!(terminal.contains("ifheld.retained_original_sha256(&owner)?!=owner_sha256"));
	assert!(!terminal.contains("observe_retained("));
	let lease = compact_owner_body(ledger_source, "request(");
	assert!(lease.starts_with("{owner.validate_current()?;"));
	assert!(!lease.contains("validate_retained("));
	assert!(!lease.contains("validate_original("));
}

fn assert_original_hia_missing_lease_gate(
	provider_source: &str,
	jobs_source: &str,
	binding_source: &str,
) {
	assert_original_hia_legacy_binding_gate(binding_source);
	let frozen = compact_owner_body(provider_source, "observe_frozen(");
	let missing = frozen.find("Ok(None)=>{").unwrap();
	let read = frozen[missing..]
		.find("jobs::observe_hia_release_ledger(")
		.unwrap();
	let current = frozen[missing..].find("ifcontract.is_current(){").unwrap();
	assert!(
		current < read,
		"retained catalogues cannot obtain a current lease reader"
	);
	let response = compact_owner_body(provider_source, "original_job_unavailable(");
	assert!(response.contains("pending_with_contract("));
	assert!(response.contains("HIA_ORIGINAL_JOB_UNAVAILABLE"));
	let jobs = compact_owner_body(
		jobs_source,
		"observe_hia_release_ledger<O: OriginalReleaseOwner>(",
	);
	let authority = jobs
		.find("owner.observe_current_authority(config)?;")
		.unwrap();
	let policy = jobs
		.find("owner.validate_observation_policy(config,false)?;")
		.unwrap();
	let custody = jobs.find("run_start_io((guard,lock),move||{").unwrap();
	assert!(authority < policy && policy < custody);
	assert!(jobs.contains("held.retained_original_sha256(&owner)"));
	assert!(jobs.contains("find_idempotent(&owner.authority().host,owner.owner_key())?.is_some()"));
	assert!(
		jobs.contains("super::hia_release_ledger::observe_original(&owner,&host,deadline,)")
			|| jobs.contains("super::hia_release_ledger::observe_original(&owner,&host,deadline)")
	);
	for source in [&jobs, &response] {
		for effect in [
			"persist_first_owner(",
			"bind_first_owner(",
			"bind_and_persist_native_lease(",
			"save_record(",
			"start_job(",
			"start_selected_release(",
			"start_native_read_release(",
			"launch_record(",
			"launch_record_with_entry(",
			"consume_hia_release_terminal(",
			"hia_worker_release::select(",
		] {
			assert!(
				!source.contains(effect),
				"missing-job observation acquired {effect}"
			);
		}
	}
}

fn assert_original_hia_selected_entry_gate(jobs_source: &str, selection_source: &str) {
	assert_eq!(
		compact_owner_body(jobs_source, "start_hia_release("),
		"{start_selected_release(params,Arc::new(SelectedAdmission::Legacy(selected))).await}",
	);
	let selected = compact_owner_body(jobs_source, "start_selected_release(");
	let params = selected
		.find("ifserde_json::to_value(&params)?!=serde_json::to_value(selected.params())?{")
		.unwrap();
	let authority = selected
		.find("selected.validate_authority(runtime_config()?)?;")
		.unwrap();
	let entry = selected
		.find("start_job_with_policy(params,false,|_|Ok(()),Some(selected)).await")
		.unwrap();
	assert!(params < authority && authority < entry);
	assert_eq!(selected.matches("start_job_with_policy(").count(), 1);
	let implementation = owner_fence_impl_body(selection_source, "SelectedAdmission");
	assert_eq!(
		compact_owner_body(implementation, "params("),
		"{matchself{Self::Legacy(owner)=>&owner.prepared.params,Self::NativeRead(owner)=>&owner.prepared.params,}}",
	);
	let authority = compact_owner_body(implementation, "validate_authority(");
	let original = authority
		.find("Self::Legacy(owner)=>(&owner.authority,Authority::capture(config)?),")
		.unwrap();
	let compare = authority.find("ifactual!=&expected{").unwrap();
	assert!(original < compare);
}

#[test]
fn hia_generic_owner_source_gate_rejects_lost_original_authority_policy_and_lease() {
	let provider = include_str!("../hia_provider.rs");
	let jobs = include_str!("jobs.rs");
	let binding = include_str!("hia_release_binding.rs");
	let ledger = include_str!("hia_release_ledger.rs");
	assert_original_hia_terminal_owner_gate(jobs, binding, ledger);
	assert_original_hia_missing_lease_gate(provider, jobs, binding);
	for (reason, selected, function, before, after) in [
		(
			"current terminal authority",
			1,
			"consume_hia_release_terminal<O: OriginalReleaseOwner>(",
			"owner.observe_current_authority(config)?;",
			"",
		),
		(
			"terminal profile validation",
			1,
			"consume_hia_release_terminal<O: OriginalReleaseOwner>(",
			"owner.validate_observation_policy(config, needs_custody)?;",
			"owner.validate_observation_policy(config, false)?;",
		),
		(
			"original terminal owner bytes",
			1,
			"consume_hia_release_terminal<O: OriginalReleaseOwner>(",
			"held.retained_original_sha256(&owner)?",
			"\"replacement\".to_owned()",
		),
		(
			"original native job",
			1,
			"consume_hia_release_terminal<O: OriginalReleaseOwner>(",
			"record.id != owner.job_id()",
			"false",
		),
		(
			"selected consumer branch",
			1,
			"consume_hia_release_terminal<O: OriginalReleaseOwner>(",
			"if needs_custody {",
			"if false {",
		),
		(
			"current lease authority",
			1,
			"observe_hia_release_ledger<O: OriginalReleaseOwner>(",
			"owner.observe_current_authority(config)?;",
			"",
		),
		(
			"original lease policy",
			1,
			"observe_hia_release_ledger<O: OriginalReleaseOwner>(",
			"owner.validate_observation_policy(config, false)?;",
			"",
		),
		(
			"original lease owner bytes",
			1,
			"observe_hia_release_ledger<O: OriginalReleaseOwner>(",
			"held.retained_original_sha256(&owner)",
			"Ok(\"replacement\".to_owned())",
		),
		(
			"missing original job",
			1,
			"observe_hia_release_ledger<O: OriginalReleaseOwner>(",
			"find_idempotent(&owner.authority().host, owner.owner_key())?.is_some()",
			"false",
		),
		(
			"no missing-job launch",
			1,
			"observe_hia_release_ledger<O: OriginalReleaseOwner>(",
			"let seconds = owner.helper_timeout_seconds();",
			"start_job(replacement); let seconds = owner.helper_timeout_seconds();",
		),
		(
			"current v1 observation",
			2,
			"observe_current_authority(",
			"self.observe(&self.tool, &self.transport_arguments, config)",
			"self.observe_retained(&self.tool, &self.transport_arguments, config).map(|_| ())",
		),
		(
			"frozen v1 profile",
			2,
			"validate_observation_policy(",
			"original.hia_worker = Some(self.prepared.profile.clone());",
			"",
		),
		(
			"v1 native profile exclusion",
			2,
			"validate_observation_policy(",
			"original.hia_native_read = None;",
			"",
		),
		(
			"v1 original ledger policy",
			2,
			"validate_observation_policy(",
			"self.ledger.validate_admission_policy(&original)?;",
			"",
		),
		(
			"v1 selected terminal policy",
			2,
			"validate_observation_policy(",
			".validate_admission_policy(&original, &self.prepared.profile, &self.ledger)?;",
			";",
		),
		(
			"current lease request",
			3,
			"request(",
			"owner.validate_current()?;",
			"owner.validate_original()?;",
		),
	] {
		let mut sources = [
			provider.to_owned(),
			jobs.to_owned(),
			binding.to_owned(),
			ledger.to_owned(),
		];
		let scope = if selected == 2 {
			owner_fence_impl_body(&sources[selected], "OriginalReleaseOwner for FrozenOwner")
		} else {
			&sources[selected]
		};
		let body = owner_fence_named_body(scope, function);
		let expected = if reason == "original terminal owner bytes" {
			2
		} else {
			1
		};
		assert_eq!(body.matches(before).count(), expected, "{reason}");
		let replacement = body.replacen(before, after, 1);
		sources[selected] = sources[selected].replacen(body, &replacement, 1);
		assert!(
			std::panic::catch_unwind(|| {
				assert_original_hia_terminal_owner_gate(&sources[1], &sources[2], &sources[3]);
				assert_original_hia_missing_lease_gate(&sources[0], &sources[1], &sources[2]);
			})
			.is_err(),
			"source audit admitted loss of {reason}"
		);
	}
}

#[test]
fn hia_shared_selected_entry_source_gate_rejects_replaced_authority_or_relaunch() {
	let jobs = include_str!("jobs.rs");
	let selection = include_str!("hia_release_selection.rs");
	assert_original_hia_selected_entry_gate(jobs, selection);
	for (reason, selected, function, before, after) in [
		(
			"legacy version selection",
			0,
			"start_hia_release(",
			"SelectedAdmission::Legacy(selected)",
			"SelectedAdmission::NativeRead(selected)",
		),
		(
			"original process request",
			0,
			"start_selected_release(",
			"serde_json::to_value(selected.params())?",
			"serde_json::to_value(&params)?",
		),
		(
			"original configured authority",
			0,
			"start_selected_release(",
			"selected.validate_authority(runtime_config()?)?;",
			"",
		),
		(
			"no reconciliation launch",
			0,
			"start_selected_release(",
			"start_job_with_policy(params, false,",
			"start_job_with_policy(params, true,",
		),
		(
			"retained admission",
			0,
			"start_selected_release(",
			"Some(selected)",
			"None",
		),
		(
			"legacy physical authority",
			1,
			"validate_authority(",
			"Self::Legacy(owner) => (&owner.authority, Authority::capture(config)?),",
			"Self::Legacy(owner) => (&owner.authority, owner.authority.clone()),",
		),
		(
			"authority comparison",
			1,
			"validate_authority(",
			"if actual != &expected {",
			"if false {",
		),
	] {
		let mut sources = [jobs.to_owned(), selection.to_owned()];
		let scope = if selected == 1 {
			owner_fence_impl_body(&sources[selected], "SelectedAdmission")
		} else {
			&sources[selected]
		};
		let body = owner_fence_named_body(scope, function);
		assert_eq!(body.matches(before).count(), 1, "{reason}");
		let replacement = body.replacen(before, after, 1);
		sources[selected] = sources[selected].replacen(body, &replacement, 1);
		assert!(
			std::panic::catch_unwind(|| {
				assert_original_hia_selected_entry_gate(&sources[0], &sources[1]);
			})
			.is_err(),
			"source audit admitted loss of {reason}"
		);
	}
}

fn assert_original_hia_terminal_gate(provider_source: &str) -> usize {
	let policy = compact_owner_body(
		owner_fence_impl_body(provider_source, "BoundWorkerObservation"),
		"terminal_consumer(",
	);
	assert_eq!(
        policy,
        concat!(
            "{if!contract.is_current(){returnNone;}matchself{",
            "Self::TerminalReport(_)=>Some(false),",
            "Self::Unconfirmed(_)=>terminal_selected.then_some(true),}}"
        ),
        "historical observations must never consume; an unconfirmed outcome still requires the captured terminal selection"
    );
	let frozen = compact_owner_body(provider_source, "observe_frozen(");
	let bound = frozen
        .find("letobserved=observe_bound_worker_with_contract(contract,owner.prepared.clone(),raw).await?;")
        .expect("terminal classification must use the original bound Worker observation");
	let gate = concat!(
		"ifletSome(prospective_failure)=",
		"observed.terminal_consumer(contract,owner.terminal.is_some()){"
	);
	let selected_failure = frozen
		.find(gate)
		.expect("the captured terminal selection must reach the current-only typed policy");
	let consumer = concat!(
		"super::runtime::jobs::consume_hia_release_terminal(",
		"owner,lock,prospective_failure,).await"
	);
	assert_eq!(
		frozen
			.matches("observe_bound_worker_with_contract(")
			.count(),
		1
	);
	assert_eq!(frozen.matches("observed.terminal_consumer(").count(), 1);
	assert_eq!(
		frozen
			.matches("super::runtime::jobs::consume_hia_release_terminal(")
			.count(),
		1,
		"only one original terminal consumer may be invoked"
	);
	let frozen_raw = owner_fence_named_body(provider_source, "observe_frozen(");
	let raw_gate = "if let Some(prospective_failure) =";
	assert_eq!(frozen_raw.matches(raw_gate).count(), 1);
	let raw_gate_start = frozen_raw.find(raw_gate).unwrap();
	let raw_guard_start = frozen_raw[raw_gate_start..].find('{').unwrap() + raw_gate_start;
	let guarded: String = owner_fence_tool_body(frozen_raw, raw_guard_start)
		.chars()
		.filter(|character| !character.is_ascii_whitespace())
		.collect();
	assert!(
		guarded.contains(consumer),
		"the sole consumer and original outcome flag must be inside the current-only policy gate"
	);
	let response = frozen
		.find("Ok(observed.into_response())")
		.expect("the same typed observation must supply the returned response");
	assert!(bound < selected_failure && selected_failure < response);
	selected_failure
}

#[test]
fn hia_terminal_source_gate_rejects_lost_authority_selection_or_duplicate_consumer() {
	let source = include_str!("../hia_provider.rs");
	let original = format!(
		"impl BoundWorkerObservation {}\nasync fn observe_frozen() {}",
		owner_fence_impl_body(source, "BoundWorkerObservation"),
		owner_fence_named_body(source, "observe_frozen(")
	);
	assert_original_hia_terminal_gate(&original);
	for (reason, before, after) in [
		(
			"historical authority",
			"if !contract.is_current() {",
			"if false {",
		),
		("original selection", "owner.terminal.is_some()", "true"),
		(
			"duplicate consumer",
			"let observed =",
			concat!(
				"let _ = super::runtime::jobs::consume_hia_release_terminal(",
				"owner.clone(), lock.clone(), true).await;\nlet observed ="
			),
		),
		(
			"bound terminal report",
			"Self::TerminalReport(_) => Some(false)",
			"Self::TerminalReport(_) => Some(true)",
		),
		(
			"unconfirmed selection",
			"terminal_selected.then_some(true)",
			"Some(true)",
		),
		(
			"unconfirmed outcome",
			"terminal_selected.then_some(true)",
			"terminal_selected.then_some(false)",
		),
		(
			"selected contract",
			"observed.terminal_consumer(contract, owner.terminal.is_some())",
			"observed.terminal_consumer(ContractView::current(), owner.terminal.is_some())",
		),
		(
			"same typed response",
			"Ok(observed.into_response())",
			"Ok(replacement.into_response())",
		),
	] {
		assert_eq!(original.matches(before).count(), 1, "{reason}");
		let changed = original.replacen(before, after, 1);
		assert!(
			std::panic::catch_unwind(|| assert_original_hia_terminal_gate(&changed)).is_err(),
			"source audit admitted loss of {reason}"
		);
	}
}

// The output owner may reuse only the original observation from this provider
// call. It still receives the complete request and validates its final lookup.
fn assert_original_hia_output_observation_gate(provider_source: &str) {
	let forwarded = compact_owner_body(provider_source, "observe_prepared_with_contract(");
	assert_eq!(
		forwarded,
		"{Ok(observe_bound_worker_with_contract(contract,prepared,raw).await?.into_response())}",
		"the ordinary response adapter must forward the complete original observation exactly once"
	);
	let observation = compact_owner_body(provider_source, "observe_bound_worker_with_contract(");
	let retained_contract = observation
		.find("prepared.require_observation_contract(contract)?;")
		.expect("output observation must retain its closed contract");
	let retained_operation = observation
		.find("letoriginal_operation=operation(&prepared,&raw)?;")
		.expect("operation identity must come from the same original observation");
	let retained_output = observation
		.find(concat!(
			"crate::native::observe_terminal_output_after_observation(",
			"&prepared.params,MAX_WORKER_BYTES,&raw,).await"
		))
		.expect("output must retain the exact original request, bound and initial observation");
	let classified = observation
        .find("classify_original_worker_observation(contract,&prepared,original_operation,&raw,output)")
        .expect("the same output and original observation must reach the typed classifier");
	assert!(retained_contract < retained_operation && retained_operation < retained_output);
	assert!(retained_output < classified);
	assert_eq!(
		observation
			.matches("crate::native::observe_terminal_output_after_observation(")
			.count(),
		1,
		"only one output observation may consume the retained initial observation"
	);
	assert!(!observation.contains("crate::native::observe_terminal_output("));
	assert_eq!(
        compact_owner_body(provider_source, "classify_original_worker_observation("),
        concat!(
            "{matchoutput{Ok(Some(output))=>{",
            "classify_original_worker_output(contract,prepared,original_operation,output)}",
            "Ok(None)=>BoundWorkerObservation::unconfirmed(incomplete_observation_with_contract(",
            "contract,prepared,original_operation,raw,)),",
            "Err(error)=>BoundWorkerObservation::unconfirmed(observation_unavailable_with_contract(",
            "contract,prepared,original_operation,&error,)),}}"
        ),
        "missing or failed output must preserve an unconfirmed original observation"
    );
	let report = compact_owner_body(provider_source, "classify_original_worker_output(");
	let contract = report
		.find("prepared.require_observation_contract(contract)?;")
		.unwrap();
	let binding = report
        .find("if!output.matches_request(&prepared.params)?||output.job_id()!=original_operation[\"job_id\"]{returnBoundWorkerObservation::unconfirmed(")
        .expect("the final full request and original job identity must be checked before classification");
	let succeeded = report
		.find("letsucceeded=output.outcome()==crate::native::NativeJobOutcome::Succeeded;")
		.expect("only the original successful native outcome may carry a domain report");
	let unsuccessful = report
		.find("if!succeeded{returnBoundWorkerObservation::unconfirmed(")
		.expect("an unsuccessful native outcome must remain unconfirmed");
	let retained_report = report
		.find("matchvalidate_report_with_contract(contract,prepared,&stdout,exit_code){")
		.expect("terminal report must use the same closed observation contract");
	let unknown = report
		.find(concat!(
			"Ok(response)ifresponse[\"status\"]==\"rejected\"&&matches!(",
			"response[\"error\"][\"code\"].as_str(),Some(\"E_HIA_REQUEST_UNKNOWN\"|",
			"\"E_HIA_TERMINATION_UNKNOWN\"))=>{BoundWorkerObservation::unconfirmed("
		))
		.expect("durable or termination uncertainty must not mint a terminal domain report");
	let terminal = report
		.find("Ok(response)=>Ok(BoundWorkerObservation::TerminalReport(response)),")
		.expect("a complete validated report must carry the original response");
	assert!(contract < binding && binding < succeeded && succeeded < unsuccessful);
	assert!(unsuccessful < retained_report && retained_report < unknown && unknown < terminal);
	assert_eq!(report.matches("validate_report_with_contract(").count(), 1);
	assert_eq!(
		report
			.matches("BoundWorkerObservation::TerminalReport(")
			.count(),
		1
	);
	assert!(report.contains("Err(_)=>BoundWorkerObservation::unconfirmed("));
}

#[test]
fn hia_output_observation_source_gate_rejects_replaced_or_duplicate_originals() {
	let source = include_str!("../hia_provider.rs");
	let original = format!(
        "async fn observe_prepared_with_contract() {}\nasync fn observe_bound_worker_with_contract() {}\nfn classify_original_worker_observation() {}\nfn classify_original_worker_output() {}",
        owner_fence_named_body(source, "observe_prepared_with_contract("),
        owner_fence_named_body(source, "observe_bound_worker_with_contract("),
        owner_fence_named_body(source, "classify_original_worker_observation("),
        owner_fence_named_body(source, "classify_original_worker_output("),
    );
	assert_original_hia_output_observation_gate(&original);
	for (reason, function, before, after) in [
        ("closed contract", "observe_bound_worker_with_contract(",
            "prepared.require_observation_contract(contract)?;", ""),
        ("initial observation", "observe_bound_worker_with_contract(",
            "MAX_WORKER_BYTES,\n\t\t&raw,", "MAX_WORKER_BYTES,\n\t\t&Value::Null,"),
        ("original request", "observe_bound_worker_with_contract(",
            "&prepared.params,\n\t\tMAX_WORKER_BYTES,", "&replacement.params,\n\t\tMAX_WORKER_BYTES,"),
        ("output bound", "observe_bound_worker_with_contract(",
            "MAX_WORKER_BYTES,", "usize::MAX,"),
        ("duplicate observation", "observe_bound_worker_with_contract(",
            "let output = crate::native::observe_terminal_output_after_observation(",
            concat!(
                "let _ = crate::native::observe_terminal_output_after_observation(",
                "&prepared.params,MAX_WORKER_BYTES,&raw,).await;\n",
                "let output = crate::native::observe_terminal_output_after_observation("
            )),
        ("final request binding", "classify_original_worker_output(",
            "output.matches_request(&prepared.params)?", "true"),
        ("original job identity", "classify_original_worker_output(",
            "output.job_id() != original_operation[\"job_id\"]", "false"),
        ("closed report contract", "classify_original_worker_output(",
            "validate_report_with_contract(contract, prepared, &stdout, exit_code)",
            "validate_report_with_contract(ContractView::current(), prepared, &stdout, exit_code)"),
        ("ordinary forwarding", "observe_prepared_with_contract(",
            "observe_bound_worker_with_contract(contract, prepared, raw)",
            "observe_bound_worker_with_contract(contract, prepared, Value::Null)"),
        ("same output classification", "observe_bound_worker_with_contract(",
            "classify_original_worker_observation(contract, &prepared, original_operation, &raw, output)",
            "classify_original_worker_observation(contract, &prepared, original_operation, &raw, Ok(None))"),
        ("same successful output", "classify_original_worker_observation(",
            "classify_original_worker_output(contract, prepared, original_operation, output)",
            "classify_original_worker_output(contract, prepared, replacement, output)"),
        ("missing output stays unknown", "classify_original_worker_observation(",
            "Ok(None) => BoundWorkerObservation::unconfirmed(", "Ok(None) => BoundWorkerObservation::TerminalReport("),
        ("output failure stays unknown", "classify_original_worker_observation(",
            "Err(error) => BoundWorkerObservation::unconfirmed(", "Err(error) => BoundWorkerObservation::TerminalReport("),
        ("classifier contract", "classify_original_worker_output(",
            "prepared.require_observation_contract(contract)?;", ""),
        ("successful native outcome", "classify_original_worker_output(",
            "if !succeeded {", "if false {"),
        ("unknown domain outcome", "classify_original_worker_output(",
            "Some(\"E_HIA_REQUEST_UNKNOWN\" | \"E_HIA_TERMINATION_UNKNOWN\")",
            "Some(\"E_HIA_REQUEST_UNKNOWN\")"),
        ("validated domain response", "classify_original_worker_output(",
            "Ok(response) => Ok(BoundWorkerObservation::TerminalReport(response))",
            "Ok(response) => Ok(BoundWorkerObservation::TerminalReport(Value::Null))"),
    ] {
        let body = owner_fence_named_body(&original, function);
        assert_eq!(body.matches(before).count(), 1, "{reason}");
        let replacement = body.replacen(before, after, 1);
        let changed = original.replacen(body, &replacement, 1);
        assert!(
            std::panic::catch_unwind(|| assert_original_hia_output_observation_gate(&changed))
                .is_err(),
            "source audit admitted loss of {reason}"
        );
    }
}

fn assert_original_hia_internal_observation_gate(
	provider_source: &str,
	native_source: &str,
	jobs_source: &str,
) {
	let legacy = compact_owner_body(provider_source, "execute_legacy(");
	let original =
		"letoriginal=crate::native::observe_hia_request(prepared.params.clone()).await?;";
	assert_eq!(
		legacy.matches(original).count(),
		1,
		"one original HIA request observation required"
	);
	assert!(!legacy.contains("crate::native::observe_request("));
	assert_eq!(
		compact_owner_body(native_source, "observe_hia_request("),
		"{require_key(&params)?;jobs::observe_hia_request(params).await}"
	);
	assert_eq!(
		compact_owner_body(native_source, "observe_request("),
		"{require_key(&params)?;jobs::observe_request(params).await}"
	);
	assert_eq!(
		compact_owner_body(jobs_source, "observe_hia_request("),
		"{observe_request_with_policy(params,true).await}"
	);
	assert_eq!(
		compact_owner_body(jobs_source, "observe_request("),
		"{observe_request_with_policy(params,false).await}"
	);
	let policy = compact_owner_body(jobs_source, "observe_request_with_policy(");
	let absent = policy
		.find(concat!(
			"letSome(existing)=find_idempotent_async(&params.host,key).await?else{",
			"returnOk(None);};"
		))
		.expect("missing binding must remain an observation-only absence");
	let digest = policy
		.find("if!matches_request(&existing,&digest)?{")
		.expect("observation must retain the original full request digest");
	let bound = policy
		.find("check_binding(&existing)?;")
		.expect("observation must retain the original physical binding");
	let read = policy
		.find("read_reuse_status(&existing,false,&mutguard,")
		.expect("observation cannot enable launch reconciliation");
	assert!(absent < digest && digest < bound && bound < read);
	let selected = compact_owner_body(jobs_source, "status_hia_request_observation(");
	let fallback = selected
		.find(concat!(
			"if!super::ssh::observation_pool_requested()||record.system_jobctl",
			"||record.execution_mode!=ExecutionMode::Operator||record.manager_scope.is_some(){",
			"returnstatus_observation(record,0).await;}"
		))
		.expect(
			"private wait must retain the explicit pool, operator and original manager boundaries",
		);
	let fresh = selected
		.find("check_binding(record)?;")
		.expect("private wait must freshly check the original binding");
	let dispatch = selected
		.find("run_job_observation(")
		.expect("private wait must use the selected closed observation transport");
	assert!(fallback < fresh && fresh < dispatch);
	assert!(selected.contains("JobObservation::PythonHiaRequestStatus{"));
	for field in [
		"job_id:&record.id,",
		"job_dir:&record.remote_job_dir,",
		"unit:&record.unit,",
		"request_digest:record.request_digest.as_deref().context(",
	] {
		assert!(
			selected.contains(field),
			"original observation field absent: {field}"
		);
	}
	for body in [&policy, &selected] {
		for effect in [
			"start_job(",
			"start_job_with_entry(",
			"start_job_with_policy(",
			"launch_record_with_entry(",
			"Command::new(",
		] {
			assert!(
				!body.contains(effect),
				"observation acquired an effect path: {effect}"
			);
		}
	}
}

#[test]
fn hia_internal_observation_source_gate_rejects_replaced_requests_and_policy_expansion() {
	let provider = include_str!("../hia_provider.rs");
	let native = include_str!("../../native.rs");
	let jobs = include_str!("jobs.rs");
	assert_original_hia_internal_observation_gate(provider, native, jobs);
	for (reason, selected, function, before, after) in [
		("original HIA request", 0, "execute_legacy(",
			"observe_hia_request(prepared.params.clone())", "observe_hia_request(replacement.params.clone())"),
		("duplicate original observation", 0, "execute_legacy(",
			"let original = crate::native::observe_hia_request(prepared.params.clone()).await?;",
			concat!("let original = crate::native::observe_hia_request(prepared.params.clone()).await?;\n",
				"let original = crate::native::observe_hia_request(prepared.params.clone()).await?;")),
		("private original key", 1, "observe_hia_request(", "require_key(&params)?;", ""),
		("unchanged public facade", 1, "observe_request(",
			"jobs::observe_request(params)", "jobs::observe_hia_request(params)"),
		("unchanged public policy", 2, "observe_request(",
			"observe_request_with_policy(params, false)", "observe_request_with_policy(params, true)"),
		("private policy", 2, "observe_hia_request(",
			"observe_request_with_policy(params, true)", "observe_request_with_policy(params, false)"),
		("missing original binding", 2, "observe_request_with_policy(",
			"return Ok(None);", "return start_job(params).await.map(Some);"),
		("original full request", 2, "observe_request_with_policy(",
			"if !matches_request(&existing, &digest)? {", "if false {"),
		("explicit pool", 2, "status_hia_request_observation(",
			"!super::ssh::observation_pool_requested()", "false"),
		("jobctl boundary", 2, "status_hia_request_observation(", "|| record.system_jobctl", ""),
		("operator boundary", 2, "status_hia_request_observation(",
			"|| record.execution_mode != ExecutionMode::Operator", ""),
		("manager boundary", 2, "status_hia_request_observation(", "|| record.manager_scope.is_some()", ""),
		("fresh physical binding", 2, "status_hia_request_observation(", "check_binding(record)?;", ""),
		("original digest", 2, "status_hia_request_observation(",
			".context(\"legacy job has no full observation binding\")?",
			".unwrap_or(\"replacement\")"),
	] {
		let mut changed = [provider.to_owned(), native.to_owned(), jobs.to_owned()];
		let body = owner_fence_named_body(&changed[selected], function);
		assert_eq!(body.matches(before).count(), 1, "{reason}");
		let replacement = body.replacen(before, after, 1);
		changed[selected] = changed[selected].replacen(body, &replacement, 1);
		assert!(std::panic::catch_unwind(|| assert_original_hia_internal_observation_gate(
			&changed[0], &changed[1], &changed[2])).is_err(),
			"source audit admitted loss of {reason}");
	}
}

fn assert_original_hia_frozen_job_binding_gate(provider_source: &str) -> usize {
	let binding = compact_owner_body(provider_source, "bind_frozen_observation(");
	assert_eq!(
		binding,
		concat!(
			"{ifraw[\"job\"][\"id\"]!=owner.job_id{",
			"bail!(\"retainedoriginalownerhasadifferentnativejobidentity\");}",
			"super::runtime::hia_release_binding::validate_observed_execution_protocols(",
			"owner,&raw[\"job\"])}"
		),
		"the extracted binding must reject a different job and retain both execution protocols"
	);
	let frozen = compact_owner_body(provider_source, "observe_frozen(");
	let gate = "ifbind_frozen_observation(&owner,&raw).is_err(){";
	let bound = frozen
		.find(gate)
		.expect("the exact frozen owner and observation must pass the extracted binding");
	assert_eq!(frozen.matches("bind_frozen_observation(").count(), 1);
	let guarded = owner_fence_tool_body(&frozen, bound + gate.len() - 1);
	assert_eq!(
		guarded,
		concat!(
			"{returnpending_with_contract(contract,&owner.prepared,operation,Some((",
			"\"HIA_OWNER_BINDING_MISMATCH\",",
			"\"Theretainedoriginalownerhasadifferentnativejobidentityorexecutionprotocol;",
			"donotexecuteorallocateanotherowner.\")));}"
		),
		"a binding failure must return the retained pending observation"
	);
	let request = frozen
		.find("crate::native::observe_request(owner.prepared.params.clone()).await")
		.unwrap();
	let prepared = frozen
		.find("observe_bound_worker_with_contract(contract,owner.prepared.clone(),raw).await?")
		.unwrap();
	assert!(request < bound && bound < prepared);
	bound
}

#[test]
fn hia_frozen_binding_source_gate_rejects_lost_job_protocol_or_refusal() {
	let source = include_str!("../hia_provider.rs");
	let original = format!(
		"fn bind_frozen_observation() {}\nasync fn observe_frozen() {}",
		owner_fence_named_body(source, "bind_frozen_observation("),
		owner_fence_named_body(source, "observe_frozen(")
	);
	assert_original_hia_frozen_job_binding_gate(&original);
	for (reason, before, after) in [
		("job comparison", "raw[\"job\"][\"id\"] != owner.job_id", "raw[\"job\"][\"id\"] == owner.job_id"),
		("job coordinate", "raw[\"job\"][\"id\"]", "raw[\"id\"]"),
		("original owner", "!= owner.job_id", "!= replacement.job_id"),
		("job refusal", "bail!(\"retained original owner has a different native job identity\");", ""),
		("retained protocols", "super::runtime::hia_release_binding::validate_observed_execution_protocols(owner, &raw[\"job\"])", "Ok(())"),
		("same observation", "bind_frozen_observation(&owner, &raw).is_err()", "bind_frozen_observation(&owner, &replacement).is_err()"),
		("binding failure", "bind_frozen_observation(&owner, &raw).is_err()", "bind_frozen_observation(&owner, &raw).is_ok()"),
		("early refusal", "return pending_with_contract(contract, &owner.prepared, operation, Some((\"HIA_OWNER_BINDING_MISMATCH\",", "pending_with_contract(contract, &owner.prepared, operation, Some((\"HIA_OWNER_BINDING_MISMATCH\","),
		("binding call", "if bind_frozen_observation(&owner, &raw).is_err()", "if false"),
		("single binding", "if bind_frozen_observation(&owner, &raw).is_err()", "let _ = bind_frozen_observation(&owner, &raw); if bind_frozen_observation(&owner, &raw).is_err()"),
	] {
		assert_eq!(original.matches(before).count(), 1, "{reason}");
		let changed = original.replacen(before, after, 1);
		assert!(
			std::panic::catch_unwind(|| assert_original_hia_frozen_job_binding_gate(&changed)).is_err(),
			"source audit admitted loss of {reason}"
		);
	}
	let call = "if bind_frozen_observation(&owner, &raw).is_err() ";
	let start = original.find(call).unwrap();
	let body = owner_fence_tool_body(&original, start + call.len());
	let guarded = &original[start..start + call.len() + body.len()];
	let observed =
		"observe_bound_worker_with_contract(contract, owner.prepared.clone(), raw).await?;";
	assert_eq!(original.matches(observed).count(), 1);
	let moved =
		original
			.replacen(guarded, "", 1)
			.replacen(observed, &format!("{observed}{guarded}"), 1);
	assert_eq!(moved.matches(guarded).count(), 1);
	assert!(
		std::panic::catch_unwind(|| assert_original_hia_frozen_job_binding_gate(&moved)).is_err(),
		"source audit admitted binding after result consumption"
	);
}

fn assert_selected_hia_dispatch_gate(server: &str) {
	let common = compact_owner_body(server, "dispatch_hia(");
	let authority = common
		.find("self.owner_binding.resolve(context,self.search_owner.as_ref().as_deref())")
		.expect("HIA original caller authority missing");
	let selection = concat!(
		"letcontract=runtime::config::runtime_config()",
		".and_then(hia_provider::selected_contract)",
		".map_err(|_|ErrorData::internal_error(",
		"\"HIAselectedcontractisunavailable\",None))?;"
	);
	let validation = concat!(
		"contract.validate_input(tool,&arguments).map_err(|error|{",
		"ErrorData::invalid_params(",
		"format!(\"HIAinputdoesnotmatchitsadvertisedcontract:{error}\"),",
		"None,)})?;"
	);
	let selected_at = common
		.find(selection)
		.expect("HIA operator-selected contract missing");
	let validated_at = common
		.find(validation)
		.expect("HIA selected-contract input validation missing");
	let dispatch = common
		.find("hia_provider::execute(tool,arguments,&self.workdir.get_current()).await")
		.expect("HIA original request dispatch missing");
	assert!(authority < selected_at && selected_at < validated_at && validated_at < dispatch);
	assert_eq!(
		selected_at + selection.len(),
		validated_at,
		"nothing may replace the operator-selected contract before validation"
	);
	for call in [
		"self.owner_binding.resolve(",
		"hia_provider::selected_contract",
		"contract.validate_input(",
		"hia_provider::execute(",
	] {
		assert_eq!(common.matches(call).count(), 1, "unique HIA gate: {call}");
	}
}

#[test]
fn selected_hia_dispatch_gate_rejects_replaced_authority_contract_or_input() {
	let original = format!(
		"fn dispatch_hia() {}",
		compact_owner_body(include_str!("../server.rs"), "dispatch_hia(")
	);
	assert_selected_hia_dispatch_gate(&original);
	for (before, after) in [
		(
			"self.owner_binding.resolve(context,self.search_owner.as_ref().as_deref())",
			"self.owner_binding.resolve(replacement,self.search_owner.as_ref().as_deref())",
		),
		(
			".and_then(hia_provider::selected_contract)",
			".and_then(hia_provider::caller_selected_contract)",
		),
		(
			"contract.validate_input(tool,&arguments)",
			"contract.validate_input(tool,&replacement)",
		),
		(
			"format!(\"HIAinputdoesnotmatchitsadvertisedcontract:{error}\"),None,)})?;",
			"format!(\"HIAinputdoesnotmatchitsadvertisedcontract:{error}\"),None,)}).ok();",
		),
		(
			"hia_provider::execute(tool,arguments,&self.workdir.get_current()).await",
			concat!(
				"hia_provider::execute(tool,arguments,&self.workdir.get_current()).await;",
				"hia_provider::execute(tool,arguments,&self.workdir.get_current()).await"
			),
		),
	] {
		assert_eq!(original.matches(before).count(), 1, "{before}");
		let changed = original.replacen(before, after, 1);
		assert!(
			std::panic::catch_unwind(|| assert_selected_hia_dispatch_gate(&changed)).is_err(),
			"source audit admitted replacement or bypass of {before}"
		);
	}
}

#[test]
fn hia_routes_retain_native_owner_admission_and_never_relaunch_an_existing_binding() {
	let server = include_str!("../server.rs");
	assert_selected_hia_dispatch_gate(server);
	for name in crate::mcp::hia_contract::TOOLS
		.iter()
		.chain(crate::mcp::hia_contract::MACOS_SCALAR_TOOLS)
	{
		let body = compact_owner_body(server, &format!("{name}("));
		assert_eq!(
			body,
			format!("{{self.dispatch_hia(\"{name}\",arguments,&context).await}}")
		);
	}
	let resource = compact_owner_body(server, "read_resource(");
	assert!(resource.contains("hia_provider::execute(\"hia_resource_read\","));
	let provider_source = include_str!("../hia_provider.rs");
	let dispatcher = compact_owner_body(provider_source, "execute(");
	let owner_lookup = dispatcher
		.find("hia_release_owner::acquire(&key,selected).await?")
		.expect("complete original owner lookup missing");
	let frozen_observation = dispatcher
		.find("returnobserve_frozen(owner,lock.clone(),tool,&arguments,config).await;")
		.expect("existing immutable owner must return through observation");
	let legacy_dispatch = dispatcher
		.find("returnexecute_legacy(tool,arguments,workdir).await;")
		.expect("unselected legacy route missing");
	let selected_dispatch = dispatcher
		.find("execute_selected(tool,arguments,workdir,config,held).await")
		.expect("selected route must retain the original owner lock");
	let original_read = dispatcher
		.find("ifletSome(lock)=&held{ifletSome(owner)=lock.read().await?{")
		.expect("existing owner must be read under the retained physical lock");
	assert!(owner_lookup < original_read && original_read < frozen_observation);
	assert!(owner_lookup < frozen_observation && frozen_observation < legacy_dispatch);
	assert!(legacy_dispatch < selected_dispatch);
	for body in [
		&dispatcher,
		&compact_owner_body(provider_source, "observe_frozen("),
		&compact_owner_body(provider_source, "observe_prepared_with_contract("),
		&compact_owner_body(provider_source, "observe_bound_worker_with_contract("),
		&compact_owner_body(provider_source, "classify_original_worker_observation("),
		&compact_owner_body(provider_source, "classify_original_worker_output("),
	] {
		assert!(!body.contains("execute_or_observe"));
		assert!(!body.contains("execute_hia_release("));
		assert!(!body.contains("start_job("));
		assert!(!body.contains("Command::new("));
	}
	let frozen = compact_owner_body(provider_source, "observe_frozen(");
	let original_body = frozen
		.find("letcontract=owner.observe_retained(tool,arguments,config)?;")
		.expect("old owner must validate the original body and authority");
	let original_request = frozen
		.find("crate::native::observe_request(owner.prepared.params.clone()).await")
		.expect("frozen observation must use the complete original process request");
	let original_job = assert_original_hia_frozen_job_binding_gate(provider_source);
	let original_prepared = frozen
		.find("observe_bound_worker_with_contract(contract,owner.prepared.clone(),raw).await?")
		.expect("the entire original PreparedRequest and contract must reach report validation");
	assert!(original_body < original_request && original_request < original_job);
	assert!(original_job < original_prepared);
	assert!(frozen.contains("pending_with_contract(contract,&owner.prepared,operation,"));
	assert!(
		frozen.contains(
			"observation_unavailable_with_contract(contract,&owner.prepared,operation,&error)"
		) || frozen.contains(
			"observation_unavailable_with_contract(contract,&owner.prepared,operation,&error,)"
		)
	);
	assert!(!frozen.contains("prepare_request("));
	assert!(!frozen.contains("hia_worker_release::select("));
	assert!(!frozen.contains("Admission"));
	assert!(!frozen.contains("bind_and_persist_native_lease("));
	let selected_failure = assert_original_hia_terminal_gate(provider_source);
	assert!(original_prepared < selected_failure);

	assert_original_hia_output_observation_gate(provider_source);
	let classified = compact_owner_body(provider_source, "classify_original_worker_output(");
	assert!(classified.contains("pending_with_contract(contract,prepared,original_operation,"));
	let observation = compact_owner_body(provider_source, "classify_original_worker_observation(");
	assert!(observation.contains(
		"incomplete_observation_with_contract(contract,prepared,original_operation,raw,)"
	));
	assert!(observation.contains(
		"observation_unavailable_with_contract(contract,prepared,original_operation,&error,)"
	));
	let selected = compact_owner_body(provider_source, "execute_selected(");
	let any_original = selected
		.find("jobs::hia_owner_present_any_host(&key).await?")
		.expect("predecessor owner lookup must cover the complete registry");
	let select = selected
		.find("super::hia_worker_release::select(config).await")
		.expect("fixed operator selection missing");
	let recheck = selected
		.find("returnobserve_frozen(owner,lock.clone(),tool,&arguments,config).await;")
		.expect("concurrent first owners must recheck the retained original lock");
	let selected_native = selected
		.find("crate::native::execute_hia_release(prepared.params.clone(),admission).await")
		.expect("selected entry must use the guarded original process owner");
	let same_lock = selected
		.find("letlock=matchmutation_lock{Some(lock)=>lock,")
		.expect("selected admission must preserve an existing physical lock");
	let same_lock_read = selected
		.find("ifletSome(owner)=lock.read().await?{")
		.expect("selected admission must recheck that same lock");
	assert!(select < same_lock && same_lock < same_lock_read && same_lock_read < recheck);
	assert!(any_original < select && select < recheck && recheck < selected_native);
	assert_eq!(
		selected
			.matches("crate::native::execute_hia_release(")
			.count(),
		1
	);
	assert!(!selected.contains("execute_or_observe"));
	assert!(!selected.contains("start_job("));
	assert!(!selected.contains("Command::new("));
	assert_original_hia_internal_observation_gate(
		provider_source,
		include_str!("../../native.rs"),
		include_str!("jobs.rs"),
	);
	let provider = compact_owner_body(provider_source, "execute_legacy(");
	let observe = provider
		.find("crate::native::observe_hia_request(prepared.params.clone()).await?;")
		.expect("original private HIA observation missing");
	let branch = provider
		.find("letraw=matchoriginal{Some(raw)=>raw,None=>{")
		.expect("existing HIA request must stay on the observation branch");
	let native_entry = provider
		.find("crate::native::execute_or_observe_with_entry(")
		.expect("guarded HIA native entry missing");
	assert!(observe < branch && branch < native_entry);
	assert_eq!(
		provider
			.matches("crate::native::execute_or_observe_with_entry(")
			.count(),
		1
	);
	assert!(!provider.contains("crate::native::execute_or_observe("));
	assert!(!provider.contains("start_job("));
	assert!(!provider.contains("Command::new("));
	let native = compact_owner_body(
		include_str!("../../native.rs"),
		"execute_or_observe_with_entry<",
	);
	assert!(native.contains("require_key(&params)?;jobs::start_job_with_entry(params,enter).await"));
	let jobs = include_str!("jobs.rs");
	assert_original_hia_terminal_owner_gate(
		jobs,
		include_str!("hia_release_binding.rs"),
		include_str!("hia_release_ledger.rs"),
	);
	let entry = compact_owner_body(jobs, "start_job_with_entry<");
	assert_eq!(
		entry,
		"{start_job_with_policy(params,false,enter,None).await}"
	);
	let selected_native =
		compact_owner_body(include_str!("../../native.rs"), "execute_hia_release(");
	assert!(selected_native
		.contains("require_key(&params)?;jobs::start_hia_release(params,admission).await"));
	assert_original_hia_selected_entry_gate(jobs, include_str!("hia_release_selection.rs"));
	let publisher = compact_owner_body(jobs, "publish_pending_selected_record(");
	let private_owner = publisher
		.find("persistence.persist_first_owner(&record.id)?;")
		.expect("complete private owner must be durable first");
	let native_lease = publisher
		.find("persistence.bind_and_persist_native_lease(&record.id,&handle,&host)?;")
		.expect("actual original native lease binding must precede public job publication");
	let public_job = publisher
		.find("save_record(record)")
		.expect("original job record publication missing");
	assert!(private_owner < native_lease && native_lease < public_job);
	assert!(publisher.contains("(guard.clone(),owner.clone(),selected),append_audit,"));
	assert!(publisher.contains("publish_pending_with("));
	let owner = compact_owner_body(jobs, "start_job_with_policy<");
	let admission = owner
		.find("let_owner_admission=super::effect_owner_fence::admit_new_effect().await?;")
		.expect("real owner fence missing");
	let retained = owner
		.find("letowner_admission=Arc::new(_owner_admission);")
		.expect("owner permit custody missing");
	let lookup = owner
		.find("find_idempotent_async(")
		.expect("existing request lookup missing");
	let durable = owner
		.find("publish_pending_record(record,&start_guard,&owner_admission)")
		.expect("durable intent must retain its owner permit");
	let launch = owner
		.find("launch_record_with_entry(")
		.expect("physical dispatch missing");
	assert!(admission < retained && retained < lookup && lookup < durable && durable < launch);
	let selected_durable = owner
		.find("publish_pending_selected_record(")
		.expect("selected physical publisher must share the original owner lane");
	assert!(lookup < selected_durable && selected_durable < launch);
	assert!(owner.contains("letretry=allow_reconcile_launch&&reconcile_retry_allowed(&existing);"));
	assert!(owner[launch..].contains("&start_guard,&owner_admission,"));
}

#[test]
fn matching_owner_receives_epoch_bound_shared_admission() {
	let f = Fixture::new();
	let p = f.admit("v4").unwrap();
	assert_eq!(p.epoch, Some(7));
	assert!(p._locked.is_some());
	assert!(f.admit("v4").is_ok()); // concurrent readers, not double exclusive writers
}
#[test]
fn wrong_owner_or_wrong_state_root_fail_before_effect() {
	let f = Fixture::new();
	assert!(f.admit("v11").is_err());
	assert!(acquire_from_root(&f.root, "v4", &f.v11_state).is_err());
	assert!(acquire_from_root(&f.root, "shadow", &f.v4_state).is_err());
}
#[test]
fn frozen_admission_fails_closed_and_preserves_no_new_effect() {
	let f = Fixture::new();
	f.write_state("v4", "frozen", 7);
	assert!(f.admit("v4").is_err());
	assert!(f.admit("v11").is_err());
}
#[test]
fn owner_epoch_transition_denies_prior_owner_and_enables_successor() {
	let f = Fixture::new();
	let guard = f.admit("v4").unwrap();
	let lock = OpenOptions::new()
		.read(true)
		.write(true)
		.open(f.root.join(".owner.lock"))
		.unwrap();
	// A transfer must be exclusive and cannot overlap the old admitted effect.
	assert_ne!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	drop(guard);
	assert_eq!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	f.write_state("v4", "frozen", 7);
	assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
	assert!(f.admit("v4").is_err()); // frozen even before successor promotion
	assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
	f.write_state("v11", "admitting", 8);
	assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
	assert!(f.admit("v4").is_err());
	assert_eq!(f.admit("v11").unwrap().epoch, Some(8));
}
#[test]
fn in_flight_old_submission_blocks_exclusive_handoff_until_release() {
	let f = Fixture::new();
	let guard = f.admit("v4").unwrap();
	let lock = f.root.join(".owner.lock");
	let (tx, rx) = mpsc::channel();
	let child = thread::spawn(move || {
		let l = OpenOptions::new()
			.read(true)
			.write(true)
			.open(lock)
			.unwrap();
		let ok = unsafe { libc::flock(l.as_raw_fd(), libc::LOCK_EX) } == 0;
		tx.send(ok).unwrap();
	});
	thread::sleep(Duration::from_millis(60));
	assert!(rx.try_recv().is_err()); // transition not admitted before old ends
	drop(guard);
	assert!(rx.recv_timeout(Duration::from_secs(3)).unwrap());
	child.join().unwrap();
}
#[test]
fn malformed_metadata_and_missing_files_refuse() {
	let f = Fixture::new();
	fs::write(f.root.join(".owner.json"), b"{bad").unwrap();
	assert!(f.admit("v4").is_err());
	f.write_state("v4", "admitting", 0);
	assert!(f.admit("v4").is_err());
	f.write_state("v4", "admitting", 7);
	fs::remove_file(f.root.join(".owner.json")).unwrap();
	assert!(f.admit("v4").is_err());
}
#[test]
fn symlinks_wrong_modes_and_replaced_lock_are_denied() {
	let f = Fixture::new();
	fs::set_permissions(
		f.root.join(".owner.json"),
		fs::Permissions::from_mode(0o644),
	)
	.unwrap();
	assert!(f.admit("v4").is_err());
	fs::set_permissions(
		f.root.join(".owner.json"),
		fs::Permissions::from_mode(0o600),
	)
	.unwrap();
	let lock = f.root.join(".owner.lock");
	fs::rename(&lock, f.root.join(".owner.lock.original")).unwrap();
	symlink(".owner.lock.original", &lock).unwrap();
	assert!(f.admit("v4").is_err());
	fs::remove_file(&lock).unwrap();
	fs::rename(f.root.join(".owner.lock.original"), lock).unwrap();
	fs::set_permissions(&f.root, fs::Permissions::from_mode(0o755)).unwrap();
	assert!(f.admit("v4").is_err());
}
#[test]
fn symlinked_ancestor_refuses_even_with_private_final_directory() {
	let f = Fixture::new();
	let via = f.temp.path().join("alias");
	symlink(&f.root, &via).unwrap();
	assert!(acquire_from_root(&via, "v4", &f.v4_state).is_err());
}
#[test]
fn unreadable_or_oversized_owner_record_refuses() {
	let f = Fixture::new();
	fs::write(
		f.root.join(".owner.json"),
		vec![b'x'; MAX_OWNER_BYTES as usize + 1],
	)
	.unwrap();
	assert!(f.admit("v4").is_err());
}

#[test]
fn invalid_or_extra_authority_fields_and_unknown_phase_refuse() {
	let f = Fixture::new();
	let path = f.root.join(".owner.json");
	let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
	value["bogus_unreviewed_flag"] = serde_json::json!(true);
	fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
	assert!(f.admit("v4").is_err());
	f.write_state("v4", "promoting_without_freeze", 8);
	assert!(f.admit("v4").is_err());
}
#[test]
fn forged_authority_root_or_lock_hardlink_refuses() {
	let f = Fixture::new();
	let root = f.root.join(".owner.lock");
	let link = f.root.join(".owner.lock.second");
	std::fs::hard_link(&root, &link).unwrap();
	assert!(f.admit("v4").is_err());
	std::fs::remove_file(link).unwrap();
	assert!(f.admit("v4").is_ok());
}

#[test]
fn owner_metadata_replacement_under_open_fd_is_rejected() {
	let f = Fixture::new();
	let dir = open_root(&f.root).unwrap();
	let old = open_record(&dir, ".owner.json", false).unwrap();
	let expected = old.metadata().unwrap();
	// An uncooperative same-UID writer swaps the pathname while the old
	// read descriptor is still valid. The re-opened inode must not match.
	f.write_state("v4", "admitting", 8);
	assert!(verify_owner_record_stable(&dir, &old, &expected).is_err());
}

#[test]
fn authority_root_rebinding_is_detected() {
	let f = Fixture::new();
	let pinned = open_root(&f.root).unwrap();
	let moved = f.temp.path().join("previous-authority");
	fs::rename(&f.root, moved).unwrap();
	fs::create_dir(&f.root).unwrap();
	fs::set_permissions(&f.root, fs::Permissions::from_mode(0o700)).unwrap();
	assert!(verify_root_path_identity(&f.root, &pinned).is_err());
}

#[test]
fn owner_controller_state_root_must_exist_and_remain_private() {
	let f = Fixture::new();
	fs::set_permissions(&f.v4_state, fs::Permissions::from_mode(0o755)).unwrap();
	assert!(f.admit("v4").is_err());
	fs::set_permissions(&f.v4_state, fs::Permissions::from_mode(0o700)).unwrap();
	assert!(f.admit("v4").is_ok());
	fs::remove_dir(&f.v4_state).unwrap();
	assert!(f.admit("v4").is_err());
	symlink(&f.v11_state, &f.v4_state).unwrap();
	assert!(f.admit("v4").is_err());
}

#[test]
fn controller_state_root_rebinding_is_detected() {
	let f = Fixture::new();
	let pinned = open_root(&f.v4_state).unwrap();
	let moved = f.temp.path().join("previous-v4-state");
	fs::rename(&f.v4_state, moved).unwrap();
	fs::create_dir(&f.v4_state).unwrap();
	fs::set_permissions(&f.v4_state, fs::Permissions::from_mode(0o700)).unwrap();
	assert!(verify_root_path_identity(&f.v4_state, &pinned).is_err());
}

// Predecessor replay inspection is implemented only on Linux; the explicit
// unsupported-platform refusal is exercised separately below.
#[cfg(target_os = "linux")]
#[test]
fn successor_replay_rejects_predecessor_host_and_key_but_allows_new_key() {
	let f = Fixture::new();
	let jobs = f.v4_state.join("jobs");
	fs::create_dir(&jobs).unwrap();
	fs::set_permissions(&jobs, fs::Permissions::from_mode(0o700)).unwrap();
	let record = serde_json::json!({
        "id":"1a14-cafe-1", "host":"main",
        "idempotency_key":"V4-OLD-PRIVATE-REQUEST",
        "request_digest":"a".repeat(64)});
	let entry = jobs.join("1a14-cafe-1.json");
	fs::write(&entry, serde_json::to_vec(&record).unwrap()).unwrap();
	fs::set_permissions(&entry, fs::Permissions::from_mode(0o600)).unwrap();
	f.write_state("v11", "admitting", 8);
	let guard = f.admit("v11").unwrap();
	assert!(guard
		.require_new_process_identity("main", Some("V4-OLD-PRIVATE-REQUEST"))
		.is_err());
	assert!(guard
		.require_new_process_identity("main", Some("V11-NEW-REQUEST"))
		.is_ok());
	assert!(guard
		.require_new_process_identity("mac", Some("V4-OLD-PRIVATE-REQUEST"))
		.is_ok());
	assert!(guard.require_new_process_identity("main", None).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn successor_replay_denies_uncertain_or_corrupt_legacy_registry() {
	let f = Fixture::new();
	let jobs = f.v4_state.join("jobs");
	fs::create_dir(&jobs).unwrap();
	fs::set_permissions(&jobs, fs::Permissions::from_mode(0o700)).unwrap();
	f.write_state("v11", "admitting", 8);
	let guard = f.admit("v11").unwrap();
	assert!(guard
		.require_new_process_identity("main", Some("NEW"))
		.is_ok());
	let uncertain = jobs.join("1a14-cafe-1.json.tmp.123");
	fs::write(&uncertain, b"").unwrap();
	fs::set_permissions(&uncertain, fs::Permissions::from_mode(0o600)).unwrap();
	assert!(guard
		.require_new_process_identity("main", Some("NEW"))
		.is_err());
	fs::remove_file(&uncertain).unwrap();
	let bad = jobs.join("1a14-cafe-1.json");
	fs::write(&bad, b"{bad").unwrap();
	fs::set_permissions(&bad, fs::Permissions::from_mode(0o600)).unwrap();
	assert!(guard
		.require_new_process_identity("main", Some("NEW"))
		.is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn successor_replay_can_scan_predecessor_past_old_32768_job_limit() {
	let f = Fixture::new();
	let jobs = f.v4_state.join("jobs");
	fs::create_dir(&jobs).unwrap();
	fs::set_permissions(&jobs, fs::Permissions::from_mode(0o700)).unwrap();
	// Real files, not a mocked counter: the old 32768-row bound would
	// deny a new V11 request even with no duplicate idempotency binding.
	for number in 0..32_769u32 {
		let identity = format!("1a14-{number:x}-1");
		let payload = serde_json::json!({"id":identity,"host":"main",
            "idempotency_key":format!("private-old-{number}"),
            "request_digest":"a".repeat(64)});
		let path = jobs.join(format!("{identity}.json"));
		fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
		fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
	}
	f.write_state("v11", "admitting", 8);
	let permit = f.admit("v11").unwrap();
	assert!(
		permit
			.require_new_process_identity("main", Some("fresh-v11-key"))
			.is_ok(),
		"safe replay scan must handle more than 32768 predecessor records"
	);
	// Algorithmic regression: once the pinned predecessor has been verified,
	// independent new keys must not trigger 16 more full 32K-record scans.
	// The bound is deliberately generous to remain robust under CI load.
	let warmed = std::time::Instant::now();
	for ordinal in 0..16 {
		let key = format!("new-v11-distinct-{ordinal}");
		assert!(permit
			.require_new_process_identity("main", Some(&key))
			.is_ok());
	}
	assert!(
		warmed.elapsed() < std::time::Duration::from_secs(2),
		"predecessor cache path fell back to a full scan per V11 effect"
	);
}

#[cfg(target_os = "linux")]
#[test]
fn successor_replay_cache_uses_same_pinned_authority_and_denies_stale_registry() {
	let f = Fixture::new();
	let jobs = f.v4_state.join("jobs");
	fs::create_dir(&jobs).unwrap();
	fs::set_permissions(&jobs, fs::Permissions::from_mode(0o700)).unwrap();
	let row = serde_json::json!({"id":"1a14-cafe-1","host":"main",
        "idempotency_key":"OLD_KEY","request_digest":"a".repeat(64)});
	let path = jobs.join("1a14-cafe-1.json");
	fs::write(&path, serde_json::to_vec(&row).unwrap()).unwrap();
	fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
	f.write_state("v11", "admitting", 8);
	let permit = f.admit("v11").unwrap();
	assert!(permit
		.require_new_process_identity("main", Some("OLD_KEY"))
		.is_err());
	for number in 0..25 {
		assert!(permit
			.require_new_process_identity("main", Some(&format!("NEW_KEY_{number}")))
			.is_ok());
	}
	// A true after-seal membership change must refuse, even when it
	// contains a V11-new idempotency key: no automatic rescan.
	let marker = jobs.join("1a14-cafe-2.json.tmp.987");
	fs::write(&marker, b"").unwrap();
	fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
	assert!(permit
		.require_new_process_identity("main", Some("NEW_AFTER_DRIFT"))
		.is_err());
	fs::remove_file(&marker).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn successor_replay_cache_cannot_be_used_by_second_authority_epoch() {
	let f = Fixture::new();
	let jobs = f.v4_state.join("jobs");
	fs::create_dir(&jobs).unwrap();
	fs::set_permissions(&jobs, fs::Permissions::from_mode(0o700)).unwrap();
	f.write_state("v11", "admitting", 8);
	let first = f.admit("v11").unwrap();
	assert!(first
		.require_new_process_identity("main", Some("SAFE_KEY"))
		.is_ok());
	drop(first);
	let marker = jobs.join("1a14-cafe-2.json.tmp.987");
	fs::write(&marker, b"").unwrap();
	fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
	f.write_state("v11", "admitting", 10);
	let later = f.admit("v11").unwrap();
	assert!(later
		.require_new_process_identity("main", Some("SAFE_KEY"))
		.is_err());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn successor_process_replay_refuses_without_linux_support() {
	for registry in ["absent", "empty", "populated"] {
		let f = Fixture::new();
		let jobs = f.v4_state.join("jobs");
		if registry != "absent" {
			fs::create_dir(&jobs).unwrap();
			fs::set_permissions(&jobs, fs::Permissions::from_mode(0o700)).unwrap();
		}
		if registry == "populated" {
			let row = serde_json::json!({"id":"1a14-cafe-1","host":"main",
				"idempotency_key":"old-key","request_digest":"a".repeat(64)});
			let path = jobs.join("1a14-cafe-1.json");
			fs::write(&path, serde_json::to_vec(&row).unwrap()).unwrap();
			fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
		}
		f.write_state("v11", "admitting", 8);
		let permit = f.admit("v11").unwrap();
		assert!(permit.has_predecessor_state());
		for (host, key) in [
			("main", Some("old-key")),
			("main", Some("new-key")),
			("other-host", Some("old-key")),
			("main", None),
		] {
			assert_eq!(
				permit
					.require_new_process_identity(host, key)
					.unwrap_err()
					.to_string(),
				"V11 predecessor replay validation requires supported Linux controller",
				"registry={registry}, host={host}, key={key:?}"
			);
		}
	}
}

#[test]
fn successor_without_predecessor_root_is_not_an_effect_owner() {
	let f = Fixture::new();
	let path = f.root.join(".owner.json");
	let record = serde_json::json!({
       "schema":SCHEMA, "owner":"v11", "epoch":8,
       "phase":"admitting", "state_root":f.v11_state});
	fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
	fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
	assert!(f.admit("v11").is_err());
	assert!(f.admit("v4").is_err());
}

#[cfg(test)]
mod isolated_pty_replay_tests {
	use super::*;
	use sha2::Digest;
	use std::os::unix::fs::PermissionsExt;
	fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
		let t = crate::mcp::runtime::test_support::physical_tempdir().unwrap();
		let root = t.path().join("authority");
		let v4 = t.path().join("old");
		let v11 = t.path().join("candidate");
		for d in [&root, &v4, &v11] {
			std::fs::create_dir(d).unwrap();
			std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
		}
		let terminals = v4.join("terminals");
		std::fs::create_dir(terminals).unwrap();
		std::fs::set_permissions(v4.join("terminals"), std::fs::Permissions::from_mode(0o700))
			.unwrap();
		std::fs::write(root.join(".owner.lock"), b"").unwrap();
		std::fs::set_permissions(
			root.join(".owner.lock"),
			std::fs::Permissions::from_mode(0o600),
		)
		.unwrap();
		let doc = serde_json::json!({
			"schema":"hepta-effect-owner-fence-v1","owner":"v11",
			"epoch":8,"phase":"admitting","state_root":v11,
			"predecessor_state_root":v4,
		});
		std::fs::write(root.join(".owner.json"), serde_json::to_vec(&doc).unwrap()).unwrap();
		std::fs::set_permissions(
			root.join(".owner.json"),
			std::fs::Permissions::from_mode(0o600),
		)
		.unwrap();
		(t, root, v4, v11)
	}
	fn persist_old_pty(old: &Path, host: &str, key: &str) -> PathBuf {
		let digest = sha2::Sha256::digest(format!("{host}\0{key}").as_bytes());
		let id = format!(
			"dpty-{}",
			digest
				.iter()
				.map(|byte| format!("{byte:02x}"))
				.collect::<String>()
		);
		let p = old.join("terminals").join(format!("{id}.json"));
		std::fs::write(
			&p,
			serde_json::to_vec(
				&serde_json::json!({"session_id":id,"host":host,"request":{"session_id":id}}),
			)
			.unwrap(),
		)
		.unwrap();
		std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
		p
	}
	#[test]
	fn successor_rejects_untrusted_predecessor_terminal_alias_and_permissions() {
		use std::os::unix::fs::symlink;
		let (_t, root, old, new) = fixture();
		let f = persist_old_pty(&old, "main", "owned");
		let permit = acquire_from_root(&root, "v11", &new).unwrap();
		std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
		assert!(permit
			.require_new_pty_identity("main", Some("owned"))
			.is_err());
		std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
		std::fs::remove_file(&f).unwrap();
		symlink("/tmp/not-trusted", &f).unwrap();
		assert!(permit
			.require_new_pty_identity("main", Some("owned"))
			.is_err());
	}
	#[cfg(target_os = "linux")]
	#[test]
	fn successor_can_start_first_keyed_pty_when_old_terminal_store_absent() {
		let (_t, root, old, new) = fixture();
		std::fs::remove_dir(old.join("terminals")).unwrap();
		let permit = acquire_from_root(&root, "v11", &new).unwrap();
		assert!(permit
			.require_new_pty_identity("main", Some("first-key"))
			.is_ok());
		assert!(permit.require_new_pty_identity("main", None).is_err());
	}
	#[test]
	fn original_v4_unfenced_replay_check_does_not_require_idempotency_key() {
		let (_t, root, old, _new) = fixture();
		let mut d: serde_json::Value =
			serde_json::from_slice(&std::fs::read(root.join(".owner.json")).unwrap()).unwrap();
		d["owner"] = serde_json::json!("v4");
		d["state_root"] = serde_json::json!(old);
		d["predecessor_state_root"] = serde_json::Value::Null;
		std::fs::write(root.join(".owner.json"), serde_json::to_vec(&d).unwrap()).unwrap();
		let permit = acquire_from_root(&root, "v4", &old).unwrap();
		assert!(!permit.has_predecessor_state());
		assert!(permit.require_new_process_identity("main", None).is_ok());
		assert!(permit
			.require_new_process_identity("main", Some("new-key"))
			.is_ok());
		assert!(permit.require_new_pty_identity("main", None).is_ok());
	}
	#[cfg(target_os = "linux")]
	#[test]
	fn successor_rejects_predecessor_pty_key_before_new_session() {
		let (_t, root, old, new) = fixture();
		persist_old_pty(&old, "main", "same-original-key");
		let permit = acquire_from_root(&root, "v11", &new).unwrap();
		assert!(permit
			.require_new_pty_identity("main", Some("same-original-key"))
			.is_err());
		assert!(permit
			.require_new_pty_identity("main", Some("new-safe-key"))
			.is_ok());
		assert!(permit
			.require_new_pty_identity("pocket4", Some("same-original-key"))
			.is_ok());
		assert!(permit.require_new_pty_identity("main", None).is_err());
	}

	#[cfg(not(target_os = "linux"))]
	#[test]
	fn successor_pty_replay_refuses_without_linux_support() {
		for registry in ["absent", "empty", "populated"] {
			let (_t, root, old, new) = fixture();
			if registry == "absent" {
				std::fs::remove_dir(old.join("terminals")).unwrap();
			} else if registry == "populated" {
				persist_old_pty(&old, "main", "old-key");
			}
			let permit = acquire_from_root(&root, "v11", &new).unwrap();
			assert!(permit.has_predecessor_state());
			for (host, key) in [
				("main", Some("old-key")),
				("main", Some("new-key")),
				("other-host", Some("old-key")),
				("main", None),
			] {
				assert_eq!(
					permit
						.require_new_pty_identity(host, key)
						.unwrap_err()
						.to_string(),
					"V11 predecessor PTY replay validation requires Linux",
					"registry={registry}, host={host}, key={key:?}"
				);
			}
		}
	}
}

#[test]
fn hia_missing_job_lease_observation_never_acquires_or_reconstructs_an_owner() {
	assert_original_hia_missing_lease_gate(
		include_str!("../hia_provider.rs"),
		include_str!("jobs.rs"),
		include_str!("hia_release_binding.rs"),
	);
}
