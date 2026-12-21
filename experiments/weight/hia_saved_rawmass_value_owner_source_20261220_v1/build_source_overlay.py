"""Construct proposed owner source; no compiler, test or scientific imports."""
from pathlib import Path
import difflib
import hashlib
import json

ROOT=Path('/home/agent/wsp601614-hia-value-owner-source-20261220-v1')
BASE=ROOT/'baseline'
OLD=ROOT/'original46686'
OUT=ROOT/'proposed'

def once(text,before,after):
    assert text.count(before)==1,before[:100]
    return text.replace(before,after,1)

def save(rel,text):
    p=OUT/rel
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('x') as f:f.write(text)

owner=(OLD/'proposed/weight_artifact_f64_gzip.rs').read_text()
owner=once(owner,'mod original_gate;\n','''mod original_gate;
#[path = "weight_saved_rawmass_value_gate.rs"]
mod rawmass_value;
#[path = "weight_saved_value_transaction.rs"]
mod value_transaction;
pub use value_transaction::TransactionRequest;
''')
owner=once(owner,'pub enum AcceptanceGate {\n','''pub enum AcceptanceGate {
	/// Fixed completed real24 loss evidence; UNKNOWN also restores without replay.
	SavedRawMassRootLoss { contract_path: String, contract_sha256: String },
''')
owner=once(owner,'\t\t\tinclude_bytes!("weight_q147_original_gate.rs").as_slice(),\n','''			include_bytes!("weight_q147_original_gate.rs").as_slice(),
			include_bytes!("weight_saved_rawmass_value_gate.rs").as_slice(),
			include_bytes!("weight_saved_rawmass_value_pins.json").as_slice(),
			include_bytes!("weight_saved_value_transaction.rs").as_slice(),
''')
owner=once(owner,'async fn check_gate(gate: &AcceptanceGate, m: &Manifest, roots: &[PathBuf]) -> Result<Value> {\n\tmatch gate {\n','''async fn check_gate(gate: &AcceptanceGate, m: &Manifest, roots: &[PathBuf]) -> Result<Value> {
	match gate {
		AcceptanceGate::SavedRawMassRootLoss { contract_path, contract_sha256 } => {
			if m.operation.generation != 0 || m.operation.direction != 0
				|| m.operation.parent_artifact_id.is_some()
			{
				bail!("saved real24 value gate requires the original forward generation");
			}
			let head = codec::decode_hex(&m.complete_head_hex, HEAD_BYTES)?;
			rawmass_value::consume(contract_path, contract_sha256,
				rawmass_value::OwnedSubject {
					artifact_id: &m.artifact_id,
					binding: rawmass_value::OwnerBinding {
						owner_sha256: m.owner_sha256.clone(),
						implementation_sha256: m.implementation_sha256.clone(),
						kernel_identity_sha256: digest(&serde_json::to_vec(&m.kernel)?),
						patch_request_id: m.operation.request.request_id.clone(),
						patch_request_digest: m.request_digest.clone(),
						source_gzip_sha256: m.operation.request.expected_source_sha256.clone(),
						target_gzip_sha256: m.operation.request.expected_target_sha256.clone(),
						source_head196_sha256: m.operation.request.expected_source_head_sha256.clone(),
						target_head196_sha256: m.operation.request.expected_target_head_sha256.clone(),
						non_q_raw_commitment_sha256: m.non_q_raw_commitment_sha256.clone(),
						problem_sha256: m.operation.request.problem_sha256.clone(),
						patch_protocol_sha256: m.operation.request.protocol_sha256.clone(),
						native_source_generation: m.operation.generation,
						published_artifact_generation: m.operation.generation + 1,
						direction: m.operation.direction,
					},
					complete_target_head: &head,
				}, roots).await
		}
''')
owner=once(owner,'AcceptanceGate::SavedOriginalQ147Gate { .. } =>\n','''AcceptanceGate::SavedOriginalQ147Gate { .. }
							| AcceptanceGate::SavedRawMassRootLoss { .. } =>
''')
owner=once(owner,'#[cfg(all(test, target_os = "linux"))]\n','''/// One retained research task; original child journals own every patch.
pub async fn value_transaction_hia_research(
	p: TransactionRequest,
	kernel: Arc<InstalledKernel>,
) -> Result<Value> {
	let config = super::super::runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	retained(async move { value_transaction::execute(p, &roots, &state, &kernel).await }).await
}

#[cfg(all(test, target_os = "linux"))]
''')
save('src/mcp/weight_artifact_f64_gzip.rs',owner)

adapter=(OLD/'proposed/weight_gzip_tools.rs').read_text()
adapter=once(adapter,"//! reimplemented here. The eight files in the owner's digest remain unchanged.\n",'''//! reimplemented here. This proposed extension has a NEW owner identity;
//! historical artifacts require their original owner version for restoration.
''')
adapter=once(adapter,'\t"weight_gzip_f64_restore",\n','\t"weight_gzip_f64_restore",\n\t"weight_gzip_f64_value_transaction",\n')
adapter=once(adapter,'pub enum Gate {\n','''pub enum Gate {
	/// Fixed real24 saved strict loss evidence; no caller-supplied pass boolean.
	SavedRawMassRootLoss {
		#[schemars(schema_with = "path_schema")]
		contract_path: String,
		#[schemars(schema_with = "sha_schema")]
		contract_sha256: String,
	},
''')
adapter=once(adapter,'\t\tmatch g {\n','''		match g {
			Gate::SavedRawMassRootLoss { contract_path, contract_sha256 } =>
				Self::SavedRawMassRootLoss { contract_path, contract_sha256 },
''')
adapter=once(adapter,'fn response(result: Value, kernel: &f64_gzip::InstalledKernel) -> Result<String> {\n','''#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValueTransactionParams {
	#[schemars(schema_with = "sha_schema")]
	pub request_id: String,
	/// Child id is SHA256("gzip-f64-real24-transaction:forward:" + request_id).
	pub patch: PatchParams,
	#[schemars(schema_with = "path_schema")]
	pub value_contract_path: String,
	#[schemars(schema_with = "sha_schema")]
	pub value_contract_sha256: String,
}

impl From<ValueTransactionParams> for f64_gzip::TransactionRequest {
	fn from(p: ValueTransactionParams) -> Self {
		Self {
			request_id: p.request_id,
			patch: p.patch.into(),
			value_contract_path: p.value_contract_path,
			value_contract_sha256: p.value_contract_sha256,
		}
	}
}

fn response(result: Value, kernel: &f64_gzip::InstalledKernel) -> Result<String> {
''')
adapter=once(adapter,'#[cfg(test)]\n','''pub async fn value_transaction(p: ValueTransactionParams) -> Result<String> {
	let kernel = installed().await?;
	let result = f64_gzip::value_transaction_hia_research(p.into(), Arc::clone(&kernel)).await?;
	response(result, &kernel)
}

#[cfg(test)]
''')
save('src/mcp/weight_gzip_tools.rs',adapter)

server=(BASE/'src/mcp/server.rs').read_text()
server=once(server,'\t"weight_gzip_f64_restore",\n','\t"weight_gzip_f64_restore",\n\t"weight_gzip_f64_value_transaction",\n')
server=once(server,'description = "Consume a fixed HeadIdentity functional gate or the original completed13452-state worker/supervisor/outer saved-policy evidence for a typed gzip/F64 forward artifact. Cached identity is not a new quality oracle.','description = "Consume HeadIdentity, original completed13452-state saved-policy evidence, original46686 R1 evidence, or the fixed real24 strict common-law loss evidence for a typed gzip/F64 forward artifact. Structural failure and strict value loss remain distinct and reject; cached evidence is not a fresh quality oracle.')
marker='\t#[tool(\n\t\ttitle = "Compute Native Support for a Weight Cohort",\n'
server=once(server,marker,'''	#[tool(
		title = "Run a Fixed Saved-Value Rejection Transaction",
		annotations(read_only_hint = false, destructive_hint = false,
			idempotent_hint = true, open_world_hint = false),
		description = "Opt-in isolated research transaction for exactly original R3 to fcfc R1 complete models. One retained owner applies the fixed Q147 patch, consumes compiled-pin real24 saved evidence, and restores exact original gzip after strict common-law root loss or UNKNOWN evidence. Bind full model/head, owner/version, generations, problem, protocol and stable child requests. Preserve original46686 23/4 failures separately. At most one forward and one inverse HIA patch; no fresh value kernel, reference, Actor, DP, training or selection. Same-key reconciliation cannot replay unknown native calls. Immutable artifacts only; no production pointer changes. The new owner cannot adopt historical-owner artifacts."
	)]
	async fn weight_gzip_f64_value_transaction(
		&self,
		Parameters(params): Parameters<super::weight_gzip_tools::ValueTransactionParams>,
	) -> Result<String, String> {
		super::weight_gzip_tools::value_transaction(params).await.map_err(|e| e.to_string())
	}

'''+marker)
save('src/mcp/server.rs',server)
for name in ['weight_saved_rawmass_value_gate.rs','weight_saved_rawmass_value_pins.json','weight_saved_value_transaction.rs']:
    save('src/mcp/'+name,(ROOT/'source'/name).read_text())
save('src/mcp/weight_q147_original_gate.rs',(OLD/'source/weight_q147_original_gate.rs').read_text())
for path in sorted(BASE.rglob('*')):
    if path.is_file() and (path.suffix=='.rs' or path.name=='Cargo.lock'):
        rel=path.relative_to(BASE)
        if not (OUT/rel).exists():save(str(rel),path.read_text())

tests=(OLD/'proposed/weight_gzip_tools_tests.rs').read_text()
tests=once(tests,'// Copyright 2026 TrillionniumFoundation\n','// Copyright 2026 Muvon Un Limited\n// Copyright 2026 TrillionniumFoundation\n')
tests=once(tests,'\tlet gates = [\n','\tlet gates = [\n\t\tjson!({"kind":"saved_raw_mass_root_loss","contract_path":"/research/value.json","contract_sha256":"f".repeat(64)}),\n')
tests=once(tests,'assert_eq!(alternatives.len(), 3);','assert_eq!(alternatives.len(), 4);')
start=tests.index('#[test]\nfn gzip_f64_mcp_v2_declares_the_new_owner_and_exact_gate_closure()')
tests=tests[:start]
names=['weight_artifact_f64_gzip.rs','weight_artifact_f64_gzip_codec.rs','weight_artifact_f64_gzip_kernel.rs',
       'weight_q147_original_gate.rs','weight_saved_rawmass_value_gate.rs','weight_saved_rawmass_value_pins.json',
       'weight_saved_value_transaction.rs','weight_artifact.rs','weight_artifact_cohort.rs',
       'weight_artifact_hia_patch.rs','rea_files.rs','../../Cargo.lock']
tests+='# [test]\nfn gzip_f64_value_owner_declares_all_twelve_implementation_members() {\n\tlet pins: [(&[u8], &str); 12] = [\n'
for name in names:
    h=hashlib.sha256((OUT/'src/mcp'/name).read_bytes()).hexdigest()
    tests+='\t\t(include_bytes!("'+name+'"), "'+h+'"),\n'
tests+='''	];
	for (bytes, expected) in pins {
		assert_eq!(Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect::<String>(), expected);
	}
}

#[test]
fn gzip_f64_value_transaction_fields_are_typed_without_acceptance_booleans() {
	let value = json!({"request_id":"a".repeat(64),"patch":patch_value(),
		"value_contract_path":"/research/value.json","value_contract_sha256":"b".repeat(64)});
	let parsed: ValueTransactionParams = serde_json::from_value(value.clone()).unwrap();
	let core: f64_gzip::TransactionRequest = parsed.into();
	assert_eq!(serde_json::to_value(core).unwrap(), value);
	for name in ["passed", "NDU_quality_admitted", "allow_loss", "state_dir", "kernel_path"] {
		let mut bad = value.clone();
		bad[name] = json!(true);
		assert!(serde_json::from_value::<ValueTransactionParams>(bad).is_err());
	}
}
'''
tests=tests.replace('# [test]','#[test]')
tp=OUT/'src/mcp/weight_gzip_tools_tests.rs'
assert tp.read_bytes()==(BASE/'src/mcp/weight_gzip_tools_tests.rs').read_bytes()
tp.write_text(tests)
changed=[]
diffs=[]
for p in sorted(OUT.rglob('*')):
    if not p.is_file():continue
    rel=str(p.relative_to(OUT));old=BASE/rel
    before=old.read_text() if old.exists() else '';after=p.read_text()
    if before!=after:
        changed.append({'path':rel,'before_sha256':hashlib.sha256(before.encode()).hexdigest() if old.exists() else None,
                        'bytes':len(after.encode()),'sha256':hashlib.sha256(after.encode()).hexdigest()})
        diffs.extend(difflib.unified_diff(before.splitlines(keepends=True),after.splitlines(keepends=True),
                     fromfile='a/'+rel if old.exists() else '/dev/null',tofile='b/'+rel))
with (ROOT/'INTEGRATION_V3_NOT_APPLIED.patch').open('x') as f:f.writelines(diffs)
with (ROOT/'SOURCE_CHANGE_MANIFEST.json').open('x') as f:
    json.dump({'schema':'hepta.real24.value-owner-source-change.v1','baseline_commit':'bf6114fabeaa41f2aadf0911abb9b433fd610c2b',
               'active_sources_modified':False,'build_test_native_calls':0,'files':changed},f,indent=2);f.write('\n')
print(json.dumps({'changed_files':len(changed),'source_only':True,'build_test_native_calls':0}))
