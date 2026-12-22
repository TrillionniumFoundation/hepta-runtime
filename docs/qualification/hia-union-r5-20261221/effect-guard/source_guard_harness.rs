mod mcp { mod hia_contract {
pub(super) const TOOLS: &[&str] = &[
	"hia_describe",
	"hia_artifact",
	"hia_read",
	"hia_context",
	"hia_inspect",
	"hia_candidate",
	"hia_verify",
	"hia_emit",
	"hia_evaluate",
	"hia_adopt",
	"hia_rollback",
	"hia_slot_status",
];
}
mod runtime {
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
fn assert_original_hia_terminal_gate(provider_source: &str) -> usize {
	let frozen = compact_owner_body(provider_source, "observe_frozen(");
	let selected_failure = frozen
		.find(
			"letprospective_failure=owner.terminal.is_some()&&response[\"status\"]!=\"completed\";",
		)
		.expect("failure consumption must require the original captured terminal selection");
	let current_guard = frozen
		.find(
			"if(response[\"status\"]==\"completed\"||prospective_failure)&&contract.is_current(){",
		)
		.expect("both terminal outcomes must retain the current-only consumer gate");
	let consumer = concat!(
		"super::runtime::jobs::consume_hia_release_terminal(",
		"owner,lock,prospective_failure,).await"
	);
	assert!(selected_failure < current_guard);
	assert_eq!(
		frozen
			.matches("super::runtime::jobs::consume_hia_release_terminal(")
			.count(),
		1,
		"only one original terminal consumer may be invoked"
	);
	let raw_frozen = owner_fence_named_body(provider_source, "observe_frozen(");
	let predicate = raw_frozen.find("contract.is_current()").unwrap();
	let gate_open = raw_frozen[predicate..].find('{').unwrap() + predicate;
	let guarded: String = owner_fence_tool_body(raw_frozen, gate_open)
		.chars()
		.filter(|value| !value.is_ascii_whitespace())
		.collect();
	assert!(
		guarded.contains(consumer),
		"the sole consumer and original outcome flag must be inside the current-only gate"
	);
	selected_failure
}

#[test]
fn hia_terminal_source_gate_rejects_lost_authority_selection_or_duplicate_consumer() {
	let original = format!(
		"async fn observe_frozen() {}",
		owner_fence_named_body(include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/mcp/hia_provider.rs"), "observe_frozen(")
	);
	assert_original_hia_terminal_gate(&original);
	for (reason, before, after) in [
		("historical authority", "&& contract.is_current()", ""),
		("original selection", "owner.terminal.is_some() && ", ""),
		(
			"duplicate consumer",
			"let prospective_failure =",
			concat!(
				"let _ = super::runtime::jobs::consume_hia_release_terminal(",
				"owner.clone(), lock.clone(), true).await;\n",
				"let prospective_failure ="
			),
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

// A reused first observation is only an input to the same original-request
// admission. Every page and the independent final owner lookup remain required.
fn assert_original_hia_output_observation(provider_source: &str, native_source: &str) -> usize {
	let provider = compact_owner_body(provider_source, "observe_prepared_with_contract(");
	let original_operation = provider
		.find("letoriginal_operation=operation(&prepared,&raw)?;")
		.expect("operation must come from this original prepared request and observation");
	let retained_output = provider
		.find(concat!(
			"crate::native::observe_terminal_output_after_observation(",
			"&prepared.params,MAX_WORKER_BYTES,&raw,).await"
		))
		.expect("observation must retain the exact original process request and raw observation");
	assert!(original_operation < retained_output);
	let wrapper = compact_owner_body(native_source, "observe_terminal_output_after_observation(");
	assert!(
		wrapper.contains(concat!(
			"observe_terminal_output_with_initial(original,max_output_bytes,Some(observed),",
			"||runtime_config()?.host(&original.host),super::observe_request,super::read,).await"
		)),
		"reused observation must preserve the original owner lookup and page reader"
	);
	let native = compact_owner_body(native_source, "observe_terminal_output_with_initial<");
	let mut previous = None;
	for required in [
		"super::require_key(original)",
		"letcomplete=observed.filter(|value|{",
		"value[\"observation_only\"]==true",
		"Some(\"succeeded\"|\"failed\"|\"cancelled\"|\"timed_out\")",
		"value[\"status\"][\"terminal_publication_confirmed\"]==true",
		"value[\"status\"][\"output_complete\"]==true",
		"value[\"status\"][\"output_durable\"]==true",
		"letSome(raw)=observe(original.clone()).await",
		"validate_observation_envelope(&envelope)",
		"validate_job(&envelope,original,configured)",
		"terminal_proof(&envelope[\"status\"],&job_id)",
		concat!(
			"pages::collect(&original.host,&job_id,proof.stdout_bytes,",
			"proof.stderr_bytes,max_output_bytes,read,).await"
		),
		"letfinal_raw=observe(original.clone()).await",
		"validate_observation_envelope(&final_envelope)",
		"validate_job(&final_envelope,original,configured)",
		"iffinal_job_id!=job_id{",
		"terminal_proof(&final_envelope[\"status\"],&job_id)",
		"iffinal_proof.is_none(){",
		"iffinal_proof.as_ref()!=Some(&proof){",
		"letrequest_digest=jobs::request_digest(original)",
	] {
		assert_eq!(
			native.matches(required).count(),
			1,
			"original observation gate differs: {required}"
		);
		let current = native.find(required).unwrap();
		if let Some(previous) = previous {
			assert!(
				previous < current,
				"original observation gate moved before its prerequisite: {required}"
			);
		}
		previous = Some(current);
	}
	for body in [&provider, &wrapper, &native] {
		for launch in [
			"execute_or_observe(",
			"execute_hia_release(",
			"start_job(",
			"admit_new_effect(",
			"Command::new(",
		] {
			assert!(
				!body.contains(launch),
				"observation must never launch or readmit an effect: {launch}"
			);
		}
	}
	retained_output
}

#[test]
fn hia_output_observation_source_gate_rejects_lost_request_publication_or_final_owner() {
	let provider = format!(
		"async fn observe_prepared_with_contract() {}",
		owner_fence_named_body(
			include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/mcp/hia_provider.rs"),
			"observe_prepared_with_contract("
		)
	);
	let native_source = include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/native_observation.rs");
	let native = format!(
		"async fn observe_terminal_output_after_observation() {}\nasync fn observe_terminal_output_with_initial<T>() {}",
		owner_fence_named_body(native_source, "observe_terminal_output_after_observation("),
		owner_fence_named_body(native_source, "observe_terminal_output_with_initial<"));
	assert_original_hia_output_observation(&provider, &native);
	for (reason, before, after) in [
		(
			"original request",
			"&prepared.params,",
			"&replacement.params,",
		),
		(
			"original raw observation",
			"\n\t\t&raw,",
			"\n\t\t&replacement,",
		),
		(
			"original operation",
			"operation(&prepared, &raw)?",
			"operation(&prepared, &replacement)?",
		),
	] {
		assert_eq!(provider.matches(before).count(), 1, "{reason}");
		let changed = provider.replacen(before, after, 1);
		assert!(
			std::panic::catch_unwind(|| assert_original_hia_output_observation(&changed, &native))
				.is_err(),
			"source audit admitted loss of {reason}"
		);
	}
	for (reason, before, after) in [
		("supplied observation", "Some(observed),", "None,"),
		("same owner callback", "super::observe_request,", "super::replacement_request,"),
		("durable publication", "value[\"status\"][\"output_durable\"] == true", "true"),
		("initial envelope", "validate_observation_envelope(&envelope)", "validate_observation_envelope(&replacement)"),
		("initial original request", "validate_job(&envelope, original, configured)", "validate_job(&envelope, replacement, configured)"),
		("initial terminal job", "terminal_proof(&envelope[\"status\"], &job_id)", "terminal_proof(&envelope[\"status\"], &replacement)"),
		("independent final lookup", "let final_raw = observe(original.clone())", "let final_raw = observe(replacement.clone())"),
		("final envelope", "validate_observation_envelope(&final_envelope)", "validate_observation_envelope(&envelope)"),
		("final original request", "validate_job(&final_envelope, original, configured)", "validate_job(&final_envelope, replacement, configured)"),
		("same final job", "if final_job_id != job_id {", "if false {"),
		("same final publication", "if final_proof.as_ref() != Some(&proof) {", "if false {"),
		("no relaunch", "let initial_started = Instant::now();", "let _ = super::start_job(original.clone()).await;\nlet initial_started = Instant::now();"),
	] {
		assert_eq!(native.matches(before).count(), 1, "{reason}");
		let changed = native.replacen(before, after, 1);
		assert!(std::panic::catch_unwind(|| assert_original_hia_output_observation(&provider, &changed)).is_err(),
			"source audit admitted loss of {reason}");
	}
}

#[test]
fn hia_routes_retain_native_owner_admission_and_never_relaunch_an_existing_binding() {
	let server = include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/mcp/server.rs");
	let common = compact_owner_body(server, "dispatch_hia(");
	let authority = common
		.find(".owner_binding.resolve(")
		.expect("HIA caller authority missing");
	let validation = common
		.find("hia_contract::validate_input(")
		.expect("HIA input validation missing");
	let dispatch = common
		.find("hia_provider::execute(")
		.expect("HIA native provider missing");
	assert!(authority < validation && validation < dispatch);
	for name in crate::mcp::hia_contract::TOOLS {
		let body = compact_owner_body(server, &format!("{name}("));
		assert_eq!(
			body,
			format!("{{self.dispatch_hia(\"{name}\",arguments,&context).await}}")
		);
	}
	let resource = compact_owner_body(server, "read_resource(");
	assert!(resource.contains("hia_provider::execute(\"hia_resource_read\","));
	let provider_source = include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/mcp/hia_provider.rs");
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
	let original_job = frozen
		.find("ifraw[\"job\"][\"id\"]!=owner.job_id{")
		.expect("the native observation must retain the exact original job");
	let original_prepared = frozen
		.find("observe_prepared_with_contract(contract,owner.prepared.clone(),raw).await?")
		.or_else(|| {
			frozen
				.find("observe_prepared_with_contract(contract,owner.prepared.clone(),raw,).await?")
		})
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

	let observation = compact_owner_body(provider_source, "observe_prepared_with_contract(");
	let retained_contract = observation
		.find("prepared.require_observation_contract(contract)?;")
		.unwrap();
	let retained_output = assert_original_hia_output_observation(
		provider_source,
		include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/native_observation.rs"),
	);
	let retained_report = observation
		.find("validate_report_with_contract(contract,&prepared,&stdout,exit_code)")
		.expect("terminal report must use the same closed observation contract");
	assert!(retained_contract < retained_output && retained_output < retained_report);
	assert!(observation.contains("output.matches_request(&prepared.params)?"));
	assert!(observation.contains("output.job_id()!=original_operation[\"job_id\"]"));
	assert!(observation.contains("pending_with_contract(contract,&prepared,original_operation,"));
	assert!(
		observation.contains(
			"observation_unavailable_with_contract(contract,&prepared,original_operation,&error)"
		) || observation.contains(
			"observation_unavailable_with_contract(contract,&prepared,original_operation,&error,)"
		)
	);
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
	let provider = compact_owner_body(provider_source, "execute_legacy(");
	let observe = provider
		.find("crate::native::observe_request(")
		.expect("original HIA observation missing");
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
		include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/native.rs"),
		"execute_or_observe_with_entry<",
	);
	assert!(native.contains("require_key(&params)?;jobs::start_job_with_entry(params,enter).await"));
	let jobs = include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/mcp/runtime/jobs.rs");
	let terminal = compact_owner_body(jobs, "consume_hia_release_terminal(");
	let current_owner = terminal
		.find("owner.observe(&owner.tool,&owner.transport_arguments,config)?;")
		.expect("terminal consumption independently requires current-contract owner validation");
	let terminal_invocation = terminal
		.find("super::hia_release_terminal::invoke(")
		.unwrap();
	let selected_failure_validation = terminal
		.find(concat!(
			"owner.terminal.as_ref().context(\"originalterminalselectionisabsent\")?",
			".validate_admission_policy(&original_config,&owner.prepared.profile,&owner.ledger)?;"
		))
		.expect("failure consumption must validate the retained original terminal profile");
	let failure_invocation = terminal
		.find("super::hia_release_terminal_profile::invoke(")
		.expect("the selected terminal profile consumer is missing");
	assert!(current_owner < selected_failure_validation);
	assert!(selected_failure_validation < failure_invocation);
	assert!(current_owner < terminal_invocation);
	assert_eq!(
		terminal
			.matches("super::hia_release_terminal::invoke(")
			.count(),
		1
	);
	assert_eq!(
		terminal
			.matches("super::hia_release_terminal_profile::invoke(")
			.count(),
		1
	);
	assert!(!terminal.contains("observe_retained("));
	let lease = compact_owner_body(include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/mcp/runtime/hia_release_ledger.rs"), "request(");
	assert!(lease.starts_with("{owner.validate()?;"));
	assert!(!lease.contains("validate_retained("));
	let entry = compact_owner_body(jobs, "start_job_with_entry<");
	assert_eq!(
		entry,
		"{start_job_with_policy(params,false,enter,None).await}"
	);
	let selected_native =
		compact_owner_body(include_str!("/home/qq/hia-wholestack-union-1da804-r5b/src/native.rs"), "execute_hia_release(");
	assert!(selected_native
		.contains("require_key(&params)?;jobs::start_hia_release(params,admission).await"));
	let selected_entry = compact_owner_body(jobs, "start_hia_release(");
	assert!(selected_entry.contains(
		"serde_json::to_value(&params)?!=serde_json::to_value(&selected.prepared.params)?"
	));
	assert!(selected_entry.contains(
		"selected.authority!=super::hia_release_owner::Authority::capture(runtime_config()?)?"
	));
	assert!(selected_entry
		.contains("start_job_with_policy(params,false,|_|Ok(()),Some(selected)).await"));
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

}}
