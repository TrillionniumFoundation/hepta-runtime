// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// SOURCE-ONLY. Append inside the existing f64_gzip::tests module. This is one
// explicitly ignored native integration test, never part of default tests.

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Real24GatePin { path: String, bytes: u64, sha256: String }

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Real24GateFixture {
	schema: String,
	expected_implementation_sha256: String,
	patch_protocol_sha256: String,
	output_root: String,
	allowed_roots: Vec<PathBuf>,
	r3: Real24GatePin,
	r1: Real24GatePin,
	r3_head: Real24GatePin,
	r1_head: Real24GatePin,
	kernel: Real24GatePin,
	profile: Real24GatePin,
	evidence: std::collections::BTreeMap<String, Real24GatePin>,
}

struct Real24GateContext {
	fixture: Real24GateFixture,
	roots: Vec<PathBuf>,
	root: PathBuf,
	kernel: Arc<InstalledKernel>,
	a: codec::Model,
	b: codec::Model,
	source_bytes: Vec<u8>,
	target_bytes: Vec<u8>,
	input_snapshots: Vec<(Real24GatePin, Vec<u8>)>,
}

async fn real24_gate_read(p: &Real24GatePin, roots: &[PathBuf]) -> Result<Vec<u8>> {
	if p.bytes == 0 || p.bytes > 2 * 1024 * 1024
		|| !super::super::super::weight_config::valid_sha256(&p.sha256)
		|| !super::super::super::weight_config::absolute_normal_path(&p.path)
	{ bail!("real24 native gate fixture pin"); }
	let b=super::super::super::rea_files::read_bounded(
		Path::new(&p.path),roots,2*1024*1024).await?;
	if b.len() as u64 != p.bytes || digest(&b) != p.sha256 {
		bail!("real24 native gate input differs from frozen complete bytes");
	}
	Ok(b)
}

async fn real24_gate_write(path: &Path, value: &Value) -> Result<()> {
	let raw=serde_json::to_vec(value)?;
	if raw.len()>128*1024 { bail!("bounded real24 gate metadata"); }
	let mut f=create_private(path).await?;
	f.write_all(&raw).await?;f.sync_all().await?;drop(f);
	tokio::fs::File::open(path.parent().context("metadata parent")?).await?.sync_all().await?;
	Ok(())
}

async fn real24_gate_load() -> Result<Real24GateContext> {
	let path=std::env::var("HEPTA_WSP_REAL24_OWNER_FIXTURE")
		.context("explicit frozen fixture required; no default inputs")?;
	let expected=std::env::var("HEPTA_WSP_REAL24_OWNER_FIXTURE_SHA256")?;
	if !super::super::super::weight_config::absolute_normal_path(&path)
		|| !super::super::super::weight_config::valid_sha256(&expected)
	{ bail!("exact fixture identity required"); }
	let fixture_path=Path::new(&path);
	let raw=super::super::super::rea_files::read_private_bounded(fixture_path,
		&[fixture_path.parent().context("fixture parent")?.to_owned()],128*1024).await?;
	if digest(&raw)!=expected { bail!("complete fixture SHA mismatch"); }
	let fixture:Real24GateFixture=unique(&raw)?;
	if fixture.schema!="hepta.real24-owner-native-gate-fixture.v1"
		|| fixture.expected_implementation_sha256!=implementation()
		|| !super::super::super::weight_config::valid_sha256(&fixture.patch_protocol_sha256)
		|| !super::super::super::weight_config::absolute_normal_path(&fixture.output_root)
		|| fixture.allowed_roots.is_empty() || fixture.allowed_roots.len()>4
		|| fixture.r3.sha256!="90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff"
		|| fixture.r1.sha256!="fcfcab250494f24bdbf63d086aa6b8246ac35e13f4978cfb432eb033feb29348"
		|| fixture.kernel.sha256!=kernel::KERNEL_SHA
		|| fixture.profile.sha256!="59d27d76bf6d545486a985e780ba8cb3836ae3b3e42416be13b058d823c4f2a0"
		|| fixture.r3_head.bytes!=196*8 || fixture.r1_head.bytes!=196*8
	{ bail!("fixed implementation/model/kernel/profile/shape preflight"); }
	let frozen:Value=unique(include_bytes!("weight_saved_rawmass_value_pins.json"))?;
	let pins=frozen["files"].as_object().context("compiled real24 pins")?;
	if fixture.evidence.len()!=21 || pins.len()!=21 { bail!("exact evidence role count"); }
	for (role,pin) in &fixture.evidence {
		if pins.get(role).and_then(|p|p.get("bytes")).and_then(Value::as_u64)!=Some(pin.bytes)
			|| pins.get(role).and_then(|p|p.get("sha256")).and_then(Value::as_str)!=Some(pin.sha256.as_str())
		{ bail!("fixture evidence differs from the compiled original experiment"); }
	}
	let mut snapshots=Vec::new();
	for p in [&fixture.r3,&fixture.r1,&fixture.r3_head,&fixture.r1_head,&fixture.kernel,&fixture.profile]
		.into_iter().chain(fixture.evidence.values()) {
		snapshots.push((p.clone(),real24_gate_read(p,&fixture.allowed_roots).await?));
	}
	let source_bytes=snapshots[0].1.clone();let target_bytes=snapshots[1].1.clone();
	let a=codec::parse_model(&source_bytes)?;let b=codec::parse_model(&target_bytes)?;
	if codec::word_bytes(&a.head)!=snapshots[2].1 || codec::word_bytes(&b.head)!=snapshots[3].1
		|| a.non_q!=b.non_q || a.head[147..]!=b.head[147..]
	{ bail!("independent saved196 words or complete non-Q raw spelling mismatch"); }
	// Loading does not invoke an export. Reuse the original qualified ELF.
	let kernel=Arc::new(InstalledKernel::load(Path::new(&fixture.profile.path),
		&fixture.profile.sha256,Path::new(&fixture.kernel.path))?);
	let root=PathBuf::from(&fixture.output_root);
	if tokio::fs::try_exists(&root).await? { bail!("native gate output is create-only"); }
	let mut builder=tokio::fs::DirBuilder::new();builder.mode(0o700).create(&root).await?;
	verify_private_directory(&root).await?;
	let mut roots=fixture.allowed_roots.clone();roots.push(root.clone());
	real24_gate_write(&root.join("INPUT_ADMISSION.json"),&json!({
		"fixture_sha256":expected,"fixture":fixture,"implementation_sha256":implementation(),
		"all27_complete_input_pins_equal":true,"full_model_and_saved196_projection_equal":true,
		"new_Actor_head_DP_training_calls":0})).await?;
	Ok(Real24GateContext{fixture,roots,root,kernel,a,b,source_bytes,target_bytes,input_snapshots:snapshots})
}

fn real24_gate_patch(c:&Real24GateContext,arm:&str)->PatchRequest {
	let id=digest(format!("real24-owner-native-functional-v1:{arm}").as_bytes());
	PatchRequest{
		request_id:value_transaction::child_key(&id,"forward"),
		source_path:c.fixture.r3.path.clone(),target_path:c.fixture.r1.path.clone(),
		expected_source_sha256:c.fixture.r3.sha256.clone(),expected_target_sha256:c.fixture.r1.sha256.clone(),
		expected_source_head_sha256:c.fixture.r3_head.sha256.clone(),expected_target_head_sha256:c.fixture.r1_head.sha256.clone(),
		problem_sha256:"f5bc58a5959ea82b20a766c6ed68a58dd047f029dec7a9feb65ee863a8799cef".into(),
		protocol_sha256:c.fixture.patch_protocol_sha256.clone(),
		// Source-centered transport envelope; not the original radius/quality gate.
		squared_q_step:SquaredBudget{numerator_hex:"40".into(),denominator_hex:"1".into()},
	}
}

fn real24_gate_forward_operation(p:PatchRequest)->Operation {
	Operation{original_r3_sha256:p.expected_source_sha256.clone(),request:p,
		parent_artifact_id:None,generation:0,direction:0}
}

fn real24_gate_request_binding(op:&Operation,roots:&[PathBuf],state:&Path,kernel:&InstalledKernel)->Result<Value> {
	Ok(json!({"schema":"hepta.weight.gzip-f64-request.v1","operation":op,
		"roots":roots,"state":state,"owner":owner_identity(state,kernel)?,
		"implementation":implementation(),"kernel":kernel.identity()}))
}

async fn real24_gate_arm(c:&Real24GateContext,arm:&str,unknown:bool)->Result<(TransactionRequest,PathBuf,Value)> {
	let state=c.root.join(format!("{arm}-state"));let p=real24_gate_patch(c,arm);
	let binding=real24_gate_request_binding(&real24_gate_forward_operation(p.clone()),&c.roots,&state,&c.kernel)?;
	let mut files=serde_json::Map::new();
	for(role,pin)in &c.fixture.evidence{files.insert(role.clone(),json!(pin.path));}
	if unknown{files.insert("roots".into(),json!(c.root.join("deliberately-absent-root-evidence.json")));}
	let contract=json!({"schema":"hepta.weight.saved-rawmass-root-loss-contract.real24.v1",
		"scientific_key":"wsp601614-rawmass-saved-potentials-threeworld24-20261220-v1",
		"expected_owner":{
			"owner_sha256":owner_identity(&state,&c.kernel)?,"implementation_sha256":implementation(),
			"kernel_identity_sha256":digest(&serde_json::to_vec(c.kernel.identity())?),
			"patch_request_id":p.request_id,"patch_request_digest":digest(&serde_json::to_vec(&binding)?),
			"source_gzip_sha256":p.expected_source_sha256,"target_gzip_sha256":p.expected_target_sha256,
			"source_head196_sha256":p.expected_source_head_sha256,"target_head196_sha256":p.expected_target_head_sha256,
			"non_q_raw_commitment_sha256":digest(&c.a.non_q),"problem_sha256":p.problem_sha256,
			"patch_protocol_sha256":p.protocol_sha256,"native_source_generation":0,
			"published_artifact_generation":1,"direction":0},"files":files});
	let path=c.root.join(format!("{arm}-value-contract.json"));real24_gate_write(&path,&contract).await?;
	Ok((TransactionRequest{request_id:digest(format!("real24-owner-native-functional-v1:{arm}").as_bytes()),
		patch:p,value_contract_path:path.to_string_lossy().into_owned(),
		value_contract_sha256:digest(&serde_json::to_vec(&contract)?)},state,contract))
}

async fn real24_gate_execute(c:&Real24GateContext,p:TransactionRequest,state:PathBuf)->Result<Value>{
	let roots=c.roots.clone();let kernel=c.kernel.clone();
	retained(async move{value_transaction::execute(p,&roots,&state,&kernel).await}).await
}

fn real24_gate_rejected(v:&Value,known:bool)->Result<()> {
	let o=&v["outcome"];let evidence=&o["validation_outcome"]["gate"]["evidence"];
	let status=if known{"KNOWN_STRICT_COMMON_LAW_ROOT_LOSS"}else{"UNKNOWN_OR_INVALID_SAVED_EVIDENCE"};
	if o["saved_value_status"]!=status || o["complete_original_gzip_restored"]!=true
		|| o["failed_candidate_preserved"]!=true
		|| o["source_gzip_sha256"]!="90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff"
		|| o["validation_outcome"]["gate"]["passed"]!=false
		|| o["validation_outcome"]["accepted_research_evidence"]!=false
		|| o["validation_outcome"]["recovery_complete"]!=true
		|| o["model_quality_admitted"]!=false || o["NDU_quality_admitted"]!=false
		|| o["incumbent_pointer_modified"]!=false || o["production_eligible"]!=false
	{bail!("complete rejection/inverse semantics");}
	if known {
		if evidence["completed_saved_value_evidence"]!=true || evidence["value_rejection"]!=true
			|| evidence["reason"]!="six_strict_common_law_root_losses"
			|| evidence["strict_negative_root_bounds"].as_array().map(Vec::len)!=Some(6)
			|| evidence["previous_original46686"]["original46686_admitted"]!=false
			|| evidence["previous_original46686"]["old_failed_indices"].as_array().map(Vec::len)!=Some(23)
			|| evidence["previous_original46686"]["new_failed_indices"].as_array().map(Vec::len)!=Some(4)
		{bail!("value consumer must finish on this subject before attributing rejection to value");}
	}else if !evidence.is_null() || !o["validation_outcome"]["gate"]["error"].is_string(){
		bail!("unknown evidence must remain an error, never a known value result");
	}
	Ok(())
}

async fn real24_gate_exact_artifacts(c:&Real24GateContext,state:&Path,v:&Value)->Result<Manifest>{
	let root=store_root(state).await?;
	let id=v["outcome"]["forward_subject"]["artifact_id"].as_str().context("forward id")?;
	let restored=v["outcome"]["restored_artifact_id"].as_str().context("inverse id")?;
	let(a,target)=read_artifact(&root,id).await?;let(b,original)=read_artifact(&root,restored).await?;
	if target!=c.target_bytes || original!=c.source_bytes
		|| codec::decode_hex(&a.complete_head_hex,codec::HEAD_BYTES)?!=codec::word_bytes(&c.b.head)
		|| codec::decode_hex(&b.complete_head_hex,codec::HEAD_BYTES)?!=codec::word_bytes(&c.a.head)
		|| a.operation.generation!=0 || a.operation.direction!=0
		|| b.operation.generation!=1 || b.operation.direction!=1
		|| b.operation.parent_artifact_id.as_deref()!=Some(id)
		|| a.owner_sha256!=b.owner_sha256 || a.implementation_sha256!=b.implementation_sha256
		|| a.kernel!=b.kernel
	{bail!("complete R3 gzip/196 head, failed candidate and owner lineage readback");}
	Ok(a)
}

async fn real24_gate_seed_inverse_unknown(c:&Real24GateContext,p:&TransactionRequest,
	state:&Path,forward:&Value)->Result<PathBuf>{
	let root=store_root(state).await?;
	let id=forward["subject"]["artifact_id"].as_str().context("forward id")?;
	let(saved,candidate)=read_artifact(&root,id).await?;
	let validation=ValidateRequest{request_id:value_transaction::child_key(&p.request_id,"value-validation"),
		artifact_id:id.into(),gate:AcceptanceGate::SavedRawMassRootLoss{
			contract_path:p.value_contract_path.clone(),contract_sha256:p.value_contract_sha256.clone()}};
	let validation_binding=json!({"schema":"hepta.weight.gzip-f64-validation-request.v1",
		"request":validation,"roots":c.roots,"state":state,
		"owner":owner_identity(state,&c.kernel)?,"kernel":c.kernel.identity()});
	let vd=digest(&serde_json::to_vec(&validation_binding)?);
	let inverse_key=digest(format!("gzip-f64-validation-inverse:{vd}").as_bytes());
	let original=codec::decode_hex(&saved.source_gzip_hex,codec::MAX_GZIP_BYTES)?;
	let old=&saved.operation.request;
	let inverse=Operation{
		request:PatchRequest{request_id:inverse_key.clone(),
			source_path:root.join(id).join("model.json.gz").to_string_lossy().into_owned(),
			target_path:old.source_path.clone(),expected_source_sha256:old.expected_target_sha256.clone(),
			expected_target_sha256:old.expected_source_sha256.clone(),
			expected_source_head_sha256:old.expected_target_head_sha256.clone(),
			expected_target_head_sha256:old.expected_source_head_sha256.clone(),
			problem_sha256:old.problem_sha256.clone(),protocol_sha256:old.protocol_sha256.clone(),
			squared_q_step:old.squared_q_step.clone()},
		parent_artifact_id:Some(id.into()),generation:1,direction:1,
		original_r3_sha256:saved.operation.original_r3_sha256.clone()};
	let binding=real24_gate_request_binding(&inverse,&[root.clone()],state,&c.kernel)?;
	let rd=digest(&serde_json::to_vec(&binding)?);
	let(a,b,edits,_)=projected(&candidate,&original,&inverse.request)?;
	let(wire,header)=native_request(&inverse,&owner_identity(state,&c.kernel)?,&rd,&edits)?;
	let intent=json!({"schema":"hepta.weight.gzip-f64-native-intent.v1",
		"request_digest":rd,"source_head_sha256":digest(&codec::word_bytes(&a.head)),
		"request_sha256":digest(&wire),"expected_header_sha256":digest(&header),
		"expected_complete_output_sha256":digest(&codec::word_bytes(&b.head)),"kernel":c.kernel.identity()});
	let _lock=lock_store(&root).await?;
	let journal=cohort::journal_directory(state,&inverse_key).await?;
	if read_record(&journal,"native.intent.json").await?.is_some()
		|| read_record(&journal,"native.returned.json").await?.is_some()
	{bail!("unknown-prefix fixture must be fresh");}
	put_json(&journal,"request.json",&binding).await?;
	put_json(&journal,"native.intent.json",&intent).await?;
	// Synthetic prefix only. No crashed process or inverse call is claimed.
	real24_gate_write(&c.root.join("SYNTHETIC_INVERSE_UNKNOWN_PREFIX.json"),&json!({
		"synthetic":true,"real_crash_recovery_claimed":false,"inverse_native_calls_so_far":0,
		"validation_request_digest":vd,"inverse_request_id":inverse_key,"journal":journal,
		"request_binding_sha256":digest(&serde_json::to_vec(&binding)?),
		"native_intent_sha256":digest(&serde_json::to_vec(&intent)?)})).await?;
	Ok(journal)
}

async fn real24_gate_cases(c:&Real24GateContext)->Result<Value>{
	let directional=super::super::super::weight_saved_rawmass_value_gate::qualify_directional_residual_counts()?;
	real24_gate_write(&c.root.join("00_DIRECTIONAL_COUNT_GATE.json"),&directional).await?;
	let mut records=Vec::new();let mut calls=0u64;
	let(known,state,contract)=real24_gate_arm(c,"known-loss",false).await?;
	real24_gate_write(&c.root.join("01_KNOWN_LOSS_INTENT.json"),&json!({
		"request":known,"state":state,"max_new_patch_calls":2})).await?;
	let actual=real24_gate_execute(c,known.clone(),state.clone()).await?;
	real24_gate_write(&c.root.join("01_KNOWN_LOSS_RETURN.json"),&actual).await?;
	real24_gate_rejected(&actual,true)?;
	if actual["actual_native_patch_calls_this_invocation"]!=2{bail!("known loss needs one forward and one inverse");}
	calls+=2;let forward=real24_gate_exact_artifacts(c,&state,&actual).await?;
	records.push(json!({"case":"known_loss_after_completed_value_consumer","native_calls":2,
		"rejection_source":"SavedRawMassRootLoss","prior46686_failed":true,"value_consumer_completed":true}));
	let replay=real24_gate_execute(c,known.clone(),state.clone()).await?;
	if replay["actual_native_patch_calls_this_invocation"]!=0 || replay["outcome"]!=actual["outcome"]{
		bail!("completed reconciliation must reuse exact outcome without native work");
	}
	real24_gate_write(&c.root.join("02_COMPLETED_RECONCILIATION.json"),&replay).await?;
	records.push(json!({"case":"completed_reconciliation","native_calls":0}));
	let mut conflict=known.clone();conflict.value_contract_sha256="00".repeat(32);
	let error=real24_gate_execute(c,conflict,state.clone()).await.err().context("changed request must fail")?;
	records.push(json!({"case":"same_key_changed_binding","error":error.to_string(),"native_calls":0}));
	for(name,field,replacement)in[
		("owner_mismatch","owner_sha256",json!("00".repeat(32))),
		("generation_mismatch","published_artifact_generation",json!(2)),
	]{
		let mut bad=contract.clone();bad["expected_owner"][field]=replacement;
		let path=c.root.join(format!("{name}-contract.json"));real24_gate_write(&path,&bad).await?;
		let gate=AcceptanceGate::SavedRawMassRootLoss{contract_path:path.to_string_lossy().into_owned(),
			contract_sha256:digest(&serde_json::to_vec(&bad)?)};
		let error=check_gate(&gate,&forward,&c.roots).await.err().context("bound subject mismatch must fail")?;
		records.push(json!({"case":name,"error":error.to_string(),"native_calls":0,
			"scope":"consumer rejection only; no new transaction"}));
	}
	let mut wrong_generation=forward.clone();wrong_generation.operation.generation=1;
	let gate=AcceptanceGate::SavedRawMassRootLoss{contract_path:known.value_contract_path.clone(),
		contract_sha256:known.value_contract_sha256.clone()};
	if check_gate(&gate,&wrong_generation,&c.roots).await.is_ok(){bail!("nonforward generation is not a value subject");}
	records.push(json!({"case":"nonforward_generation_refused_before_consumer","native_calls":0}));
	let(unknown,unknown_state,_)=real24_gate_arm(c,"missing-evidence",true).await?;
	real24_gate_write(&c.root.join("07_UNKNOWN_INTENT.json"),&json!({
		"request":unknown,"state":unknown_state,"max_new_patch_calls":2})).await?;
	let actual_unknown=real24_gate_execute(c,unknown,unknown_state.clone()).await?;
	real24_gate_write(&c.root.join("07_UNKNOWN_RETURN.json"),&actual_unknown).await?;
	real24_gate_rejected(&actual_unknown,false)?;
	if actual_unknown["actual_native_patch_calls_this_invocation"]!=2{bail!("unknown needs one forward and one inverse");}
	real24_gate_exact_artifacts(c,&unknown_state,&actual_unknown).await?;calls+=2;
	records.push(json!({"case":"unknown_evidence_inverse","native_calls":2,
		"known_value_rejection_claimed":false,"structure_gate_was_not_invoked":true}));
	let(blocked,blocked_state,_)=real24_gate_arm(c,"blocked-inverse",false).await?;
	let op=real24_gate_forward_operation(blocked.patch.clone());
	let roots=c.roots.clone();let state_copy=blocked_state.clone();let kernel=c.kernel.clone();
	real24_gate_write(&c.root.join("08_BLOCKED_FORWARD_INTENT.json"),&json!({
		"operation":op,"state":blocked_state,"max_new_patch_calls":1})).await?;
	let prefix=retained(async move{operate(op,&roots,&state_copy,&kernel,None).await}).await?;
	real24_gate_write(&c.root.join("08_BLOCKED_FORWARD_RETURN.json"),&prefix).await?;
	if prefix["actual_native_patch_calls_this_invocation"]!=1{bail!("one genuine forward prefix");}calls+=1;
	let inverse_journal=real24_gate_seed_inverse_unknown(c,&blocked,&blocked_state,&prefix).await?;
	let original_intent=read_record(&inverse_journal,"native.intent.json").await?.context("seeded intent")?;
	for ordinal in[9,10]{
		let error=real24_gate_execute(c,blocked.clone(),blocked_state.clone()).await.err()
			.context("incomplete inverse must not report completion")?;
		let message=format!("{error:#}");
		if !message.contains("UNKNOWN native completion") || !message.contains("native replay is forbidden"){
			bail!("inverse stopped for the wrong reason: {message}");
		}
		let validation_key=value_transaction::child_key(&blocked.request_id,"value-validation");
		let vj=cohort::journal_directory(&blocked_state,&validation_key).await?;
		let gate_raw=read_record(&vj,"validation.gate.json").await?.context("actual completed negative value gate")?;
		let g:Value=unique(&gate_raw)?;
		if g["passed"]!=false || g["evidence"]["value_rejection"]!=true
			|| g["evidence"]["completed_saved_value_evidence"]!=true
			|| g["evidence"]["previous_original46686"]["original46686_admitted"]!=false
			|| read_record(&vj,"validation.outcome.json").await?.is_some()
			|| read_record(&inverse_journal,"native.returned.json").await?.is_some()
			|| read_record(&inverse_journal,"outcome.json").await?.is_some()
			|| read_record(&inverse_journal,"native.intent.json").await?.as_deref()!=Some(original_intent.as_slice())
		{bail!("unknown inverse must retain value rejection and no return or completion");}
		let root=store_root(&blocked_state).await?;
		let id=prefix["subject"]["artifact_id"].as_str().context("retained candidate id")?;
		let(_,retained)=read_artifact(&root,id).await?;
		if retained!=c.target_bytes{bail!("unknown inverse changed the failed candidate");}
		let report=json!({"ordinal":ordinal,"error":message,"expected_error":true,
			"completed_value_gate":g,"inverse_intent_unchanged":true,"new_native_inverse_calls":0,
			"failed_candidate_retained":true,"synthetic_unknown_prefix":true,"actual_crash_recovery_claimed":false});
		real24_gate_write(&c.root.join(format!("{ordinal:02}_INVERSE_UNKNOWN.json")),&report).await?;
		records.push(report);
	}
	let mut forged=serde_json::to_value(&known)?;forged["passed"]=json!(true);
	if serde_json::from_value::<TransactionRequest>(forged).is_ok(){bail!("caller pass flag must be rejected");}
	records.push(json!({"case":"caller_pass_flag_refused","native_calls":0}));
	for(p,original)in &c.input_snapshots{
		if real24_gate_read(p,&c.fixture.allowed_roots).await?!=*original{bail!("complete input changed");}
	}
	if calls!=5 || records.len()!=10{bail!("fixed functional gate totals");}
	Ok(json!({"schema":"hepta.real24-owner-native-functional-result.v1","passed":true,"cases":records,
		"expected_actual_patch_calls":5,"observed_completed_patch_calls":calls,
		"directional_count_cases":22,"directional_count_accepted":6,"directional_count_rejected":16,
		"directional_count_report_sha256":digest(&serde_json::to_vec(&directional)?),
		"value_consumer_completed_known_loss":2,"value_consumer_unknown_evidence":1,
		"consumer_owner_or_generation_mismatch_refusals":2,
		"completed_reconciliation_native_calls":0,"unknown_inverse_reconciliation_native_calls":0,
		"original46686_gate_invocations":0,"prior_original46686_failure_preserved":true,
		"genuine_forward_invocations":3,"genuine_inverse_invocations":2,
		"synthetic_unknown_inverse_prefixes":1,"actual_crash_recovery_claimed":false,
		"new_value_native_Actor_DP_training_calls":0,"new_HIA_builds":0,
		"MCP_transport_exercised":false,"production_eligible":false,
		"active_incumbent_pointer_modified":false,"all_original_inputs_complete_readback_equal":true}))
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires root-admitted exact real24 fixture and five bounded native patches; never run by default"]
async fn real24_value_owner_native_functional_gate_once(){
	let c=match real24_gate_load().await{Ok(c)=>c,Err(e)=>panic!("real24 preflight failed before native work: {e:#}")};
	let result=real24_gate_cases(&c).await;
	let summary=match &result{
		Ok(v)=>v.clone(),Err(e)=>json!({"schema":"hepta.real24-owner-native-functional-result.v1",
			"passed":false,"error":format!("{e:#}"),"native_counts_if_interrupted":"unknown; preserve journals",
			"automatic_retry":false,"new_value_native_Actor_DP_training_calls":0,"production_eligible":false}),
	};
	let written=real24_gate_write(&c.root.join("RESULT.json"),&summary).await;
	assert!(written.is_ok(),"functional result retention failed: {written:?}");
	assert!(result.is_ok(),"real24 functional gate failed: {result:?}");
}
