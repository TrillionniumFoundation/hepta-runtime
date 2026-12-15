function auditMetadata(actualFiles, fixedBinding, inputPins, sourceProtocol, proposalRequest, hash) {
 const canonical=v=>JSON.stringify(v&&typeof v==="object"&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,JSON.parse(canonical(v[k]))])):Array.isArray(v)?v.map(x=>JSON.parse(canonical(x))):v);
 const m=Object.fromEntries(actualFiles.map(f=>[f.path,JSON.parse(f.content)]));
 const specs=Object.fromEntries(actualFiles.map(f=>[f.path,{bytes:f.bytes,sha256:f.sha256}]));
 const p=m["proposal/PROFILE_NOT_READY.json"],pipe=m["proposal/FEATURE_PIPELINE.json"],r=m["proposal/OWNER_REGISTRY.json"],rr=m["proposal/REVIEW_REQUIRED.json"],receipt=m["proposal/PROPOSAL_RECEIPT.json"],transport=m["TRANSPORT_COMPLETE.json"],intent=m["PROPOSAL_EXEC_INTENT.json"];
 const components=["weights","encoder","tokenizer","preprocessor","projection","features","input_world_law","numeric_profile","generation"];
 const extra=["retained_numeric_profile","adapter_protocol","pipeline","registry","review"];
 const proofRows=Object.entries(p.files).map(([role,s])=>({role,...s,category:extra.includes(role)?"registered_in_addition_to_proof_input_reads":"proof_input_file_read"}));
 const rawReads=proofRows.filter(x=>x.category==="proof_input_file_read");
 const gen={...pipe.components.generation.binding};delete gen.generation_id;
 const checks={
   all_eight_file_hashes:actualFiles.length===8&&actualFiles.every(f=>hash(f.content)===f.sha256),
   original_fence_binding_exact:canonical(m["FENCE_BINDING.json"])===canonical(fixedBinding),
   unchanged_source_commit:transport.publication_commit==="f31a05a26d3a01f985839097d44d476d211fb20a",
   new_context_restoration_status:transport.status==="retained_bytes_restored_in_new_context"&&transport.original_operator_history==="UNKNOWN"&&transport.original_request_replayed===false&&transport.profile_activated===false&&transport.effect_admission===false,
   whole_archive_count:transport.counts.archive_members_authenticated===178&&transport.counts.prepared_files_restored===14,
   no_numerical_reexecution:transport.counts.native_model_solver_DP_build_calls===0&&transport.counts.checkpoint_JSON_decodes===0&&transport.counts.tensor_elements_interpreted===0&&transport.counts.original_preparation_or_qualification_reexecuted===false,
   proposal_status:receipt.status===p.status&&p.status==="NOT_READY"&&p.unresolved.length===1,
   proposal_links:receipt.profile_sha256===specs["proposal/PROFILE_NOT_READY.json"].sha256&&receipt.pipeline_sha256===specs["proposal/FEATURE_PIPELINE.json"].sha256&&receipt.registry_sha256===specs["proposal/OWNER_REGISTRY.json"].sha256,
   explicit_no_authority:rr.claims_reviewed===false&&rr.reviewed_components.length===0&&rr.typed_na_claims.length===0&&pipe.authority_granted===false&&p.production_eligible===false,
   registered_roles_27:Object.keys(p.files).length===27&&receipt.proof_file_count===27,
   proof_inputs_22:rawReads.length===22&&proposalRequest.budgets.proof_input_file_reads===22,
   exact_input_bytes:rawReads.reduce((a,x)=>a+x.bytes,0)===receipt.proof_bytes_read&&receipt.proof_bytes_read===1236788,
   nine_components:Object.keys(pipe.components).sort().join("|")===components.slice().sort().join("|"),
   all_component_binding_digests:components.every(k=>hash(canonical(pipe.components[k].binding))===pipe.components[k].binding_sha256),
   roles_complete_and_no_self_proof:components.every(k=>pipe.components[k].proof_roles.every(role=>role in p.files&&!["pipeline","registry","review","adapter_protocol"].includes(role))),
   complete_weight_identity:pipe.components.weights.binding.artifact_sha256===inputPins.checkpoints.A.sha256&&pipe.components.weights.binding.canonical_sha256===inputPins.checkpoints.A.canonical_sha256,
   code_configuration_identity:["encoder","preprocessor","projection"].every(k=>{const c=pipe.components[k];return c.binding.code_manifest_sha256===hash(canonical(Object.fromEntries(c.proof_roles.map(role=>[role,p.files[role].sha256]))))&&c.binding.configuration_sha256===p.files.parent_artifact.sha256;}),
   typed_tokenizer_NA_only:pipe.components.tokenizer.kind==="typed_not_applicable"&&pipe.components.tokenizer.binding.reason==="numeric_causal_state_without_text_tokenization"&&pipe.components.tokenizer.binding.source_contract_sha256===inputPins.historical_source_binding.historical_files["vendor/frozen_joint/legacy_task.py"]&&components.filter(k=>pipe.components[k].kind==="typed_not_applicable").join()==="tokenizer",
   current_full_hidden_worlds:canonical(pipe.components.features.binding.worlds)===canonical(inputPins.world_identity.map(w=>({world_id:w.world_id,states:w.states,H_sha256:w.snapshot_H_sha256})))&&pipe.components.features.binding.width===49&&pipe.components.features.binding.dtype==="binary64_little_endian",
   old_H_difference_preserved:inputPins.world_identity.every(w=>w.snapshot_H_sha256!==w.original_frozen_H_sha256),
   numeric_original_execution:pipe.components.numeric_profile.binding.retained_runtime_sha256===inputPins.numeric_profile.private_report_sha256&&pipe.components.numeric_profile.binding.original_execution_archive_sha256===inputPins.archives.Q26.sha256,
   point_law_semantics:pipe.components.input_world_law.binding.value_semantics==="stored_binary64_normalized_point_graph_exact_fraction"&&pipe.components.input_world_law.binding.snapshot_archive_sha256===inputPins.snapshot_archive_sha256&&pipe.components.input_world_law.binding.world_identity_sha256===hash(canonical(inputPins.world_identity)),
   generation_consistent:pipe.generation_id===hash(canonical(gen))&&p.scope.generation_id===pipe.generation_id&&gen.numeric_profile_sha256===inputPins.numeric_profile.private_report_sha256&&gen.H_worlds_sha256===hash(canonical(pipe.components.features.binding.worlds)),
   scope_session_unchanged:p.scope.scope_id===proposalRequest.arguments["scope-id"]&&p.session_id===proposalRequest.arguments["session-id"]&&p.scope.principal_uid===1000&&pipe.scope_id===p.scope.scope_id,
   registry_crosslinks:r.input_binding_sha256===sourceProtocol.fixed_dependencies.input_binding&&r.feature_pipeline_sha256===specs["proposal/FEATURE_PIPELINE.json"].sha256&&r.adapter_protocol_sha256===receipt.source_protocol_sha256,
   review_crosslinks:rr.feature_pipeline_sha256===receipt.pipeline_sha256&&rr.registry_sha256===receipt.registry_sha256&&rr.adapter_protocol_sha256===receipt.source_protocol_sha256&&rr.not_a_signature===true&&rr.trust_original_executor===true,
   original_control_limits:intent.CPU===1&&intent.RLIMIT_CPU===30&&intent.RLIMIT_AS===268435456&&intent.max_wall_seconds===60&&intent.same_pid_exec===true&&intent.always_NOT_READY===true&&intent.native_model_solver_DP_build_calls===0&&intent.retry===false
 };
 return {schema:"wsp-independent-not-ready-metadata-review-v1",checks,all_checks_passed:Object.values(checks).every(x=>x===true),check_count:Object.keys(checks).length,
 registered_proof_roles:proofRows,registered_proof_role_count:27,registered_proof_total_bytes:proofRows.reduce((a,x)=>a+x.bytes,0),
 original_proof_file_read_count:rawReads.length,original_proof_bytes_read:rawReads.reduce((a,x)=>a+x.bytes,0),five_added_registry_roles:proofRows.filter(x=>extra.includes(x.role)),
 pipeline_worlds:pipe.components.features.binding.worlds,status:"NOT_READY_PRESERVED",activation_performed:false,native_calls:0,new_model_solver_DP_checkpoint_decodes:0,
 trust_scope:"Eight actual metadata files read completely; original proof payloads were not reread by this audit. Their declared identities are compared to frozen pins and producer source. Root must review actual execution/semantic trust before activation.",
 claim:"27 registry entries, 22 proof() input-file reads, plus runtime-member/adapter-protocol/three generated document roles; different counters, not a claimed <=22 registry."};
}
