// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Prepared synthetic unit tests. No actual checkpoint, server or native call.
use super::*;
use super::super::weight_joint196_plan as plan;
use super::super::weight_joint196_registry::{EvidenceRecord, LinearRegistration};

fn pin(path: &str, raw: &[u8]) -> FilePin {
    FilePin {path:path.into(),bytes:raw.len() as u64,sha256:registry::sha(raw)}
}
fn fixture() -> (PlanRegistration, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let before = vec![0u8;196*8];
    let mut after = before.clone();
    after[..8].copy_from_slice(&0.25f64.to_le_bytes());
    let hex = |raw:&[u8]|raw.iter().map(|b|format!("{b:02x}")).collect::<String>();
    let belief = registry::sha(&before[147*8..]);
    let saved = b"{\"fixture_only\":true}\n".to_vec();
    let terminal = b"{\"fixture_terminal\":true}\n".to_vec();
    let evidence = plan::ApprovedEvidence {
        key:"synthetic-evidence".into(),result_sha256:registry::sha(&saved),
        source_baseline_sha256:"1".repeat(64),target_candidate_sha256:"2".repeat(64),
        design_sha256:"5".repeat(64),fixed_upstream_sha256:"4".repeat(64),fixed_belief_sha256:belief.clone(),
        evaluator_sha256:"8".repeat(64),owner_terminal_sha256:registry::sha(&terminal),
        record_scope:"synthetic_fixture_only".into(),evaluated_world_manifest_sha256:"9".repeat(64),
        transition_law_contract_sha256:"a".repeat(64),evaluated_worlds:1,evaluated_states:1,
        exposed_finite_design_only:true,
    };
    let p: plan::PlanParams = serde_json::from_value(json!({
        "schema":"hepta.weight.joint196.traceable-plan-request.v1",
        "source_path":"/research/source.gz","target_path":"/research/candidate.gz",
        "source_gzip_sha256":"1".repeat(64),"target_gzip_sha256":"2".repeat(64),
        "source_head_sha256":registry::sha(&before),"target_head_sha256":registry::sha(&after),
        "source_head_le_hex":hex(&before),"target_head_le_hex":hex(&after),
        "source_non_q_raw_sha256":"3".repeat(64),"target_non_q_raw_sha256":"3".repeat(64),
        "fixed_upstream_sha256":"4".repeat(64),"fixed_belief_sha256":belief,
        "design_sha256":"5".repeat(64),"problem_sha256":"6".repeat(64),"protocol_sha256":"7".repeat(64),
        "constraint_bindings":(["reference_value_comparison","protected_path_comparison","target_action_comparison","belief_trust","parent_radius"].iter().map(|f|json!({
            "family":f,"manifest_sha256":"b".repeat(64),"compiler_sha256":"c".repeat(64),"rows":10,
            "input_design_sha256":"5".repeat(64),"arithmetic_contract_sha256":"d".repeat(64)
        })).collect::<Vec<_>>()),
        "state_witnesses":[{"state_key":"synthetic-target","hidden_row_sha256":"e".repeat(64),
            "legal_mask":63,"required_action":1,"role":"target","law_manifest_sha256":"a".repeat(64),"path_evidence_sha256":"f".repeat(64)}],
        "squared_q_step":{"numerator_hex":"1","denominator_hex":"1"},
        "saved_value_evidence_key":"synthetic-evidence"
    })).unwrap();
    let prepared = plan::prepare(p.clone(), &evidence, &saved).unwrap();
    let request = serde_json::to_vec(&p).unwrap();
    let rows = serde_json::to_vec(&json!({
        "schema":"hepta.weight.joint196.registered-linear-batch.v1",
        "plan_sha256":prepared.plan_sha256,"family":"reference_value_comparison","first_row":0,
        "rows":[{"row_id":"a".repeat(64),"terms":[{"q_index":0,"coefficient_le_hex":hex(&1f64.to_le_bytes())}],
            "rhs_numerator_hex":"1","rhs_denominator_hex":"4","strict":false}]
    })).unwrap();
    let record = EvidenceRecord {
        key:evidence.key,result_sha256:evidence.result_sha256,source_baseline_sha256:evidence.source_baseline_sha256,
        target_candidate_sha256:evidence.target_candidate_sha256,design_sha256:evidence.design_sha256,
        fixed_upstream_sha256:evidence.fixed_upstream_sha256,fixed_belief_sha256:evidence.fixed_belief_sha256,
        evaluator_sha256:evidence.evaluator_sha256,owner_terminal_sha256:evidence.owner_terminal_sha256,
        record_scope:evidence.record_scope,evaluated_world_manifest_sha256:evidence.evaluated_world_manifest_sha256,
        transition_law_contract_sha256:evidence.transition_law_contract_sha256,
        evaluated_worlds:1,evaluated_states:1,exposed_finite_design_only:true,
    };
    let entry = PlanRegistration {
        plan_key:"synthetic-plan".into(),request:pin("/research/request.json",&request),
        expected_plan_sha256:prepared.plan_sha256,
        saved_result:pin("/research/result.json",&saved),owner_terminal:pin("/research/terminal.json",&terminal),
        evidence:record,linear_batches:vec![LinearRegistration {
            batch_key:"comparison-0".into(),file:pin("/research/rows.json",&rows),
            family:plan::RowFamily::ReferenceValueComparison,family_manifest_sha256:"b".repeat(64),
            compiler_sha256:"c".repeat(64),arithmetic_contract_sha256:"d".repeat(64),first_row:0,rows:1,
        }],original_owner_subject:None,
    };
    (entry,request,saved,terminal,rows)
}
fn registry_value(entry: &PlanRegistration) -> Value {
    json!({"schema":"hepta.weight.joint196.operator-registry.research.v1","registry_id":"unit-test",
        "production_enabled":false,"quality_admission":false,"entries":[entry]})
}

#[test]
fn joint196_mcp_requests_cannot_supply_evidence_or_execution_parameters() {
    let base=json!({"expected_registry_sha256":"a".repeat(64),"plan_key":"synthetic-plan"});
    assert!(serde_json::from_value::<PrepareParams>(base.clone()).is_ok());
    for field in ["approved_evidence","evidence","source_path","target_path","weights","rows",
        "registry_path","registry","kernel_path","compiler","state_dir","quality_admission"] {
        let mut bad=base.clone();bad[field]=json!("caller-value");
        assert!(serde_json::from_value::<PrepareParams>(bad).is_err(),"{field}");
    }
    let mut inverse=base;inverse["expected_plan_sha256"]=json!("b".repeat(64));
    inverse["subject_bytes"]=json!("caller-owner-subject");
    assert!(serde_json::from_value::<InverseParams>(inverse).is_err());
}

#[test]
fn joint196_mcp_schemas_are_closed_and_bounded() {
    let schemas=[serde_json::to_value(schemars::schema_for!(CatalogParams)).unwrap(),
        serde_json::to_value(schemars::schema_for!(PrepareParams)).unwrap(),
        serde_json::to_value(schemars::schema_for!(LinearParams)).unwrap(),
        serde_json::to_value(schemars::schema_for!(InverseParams)).unwrap()];
    for value in schemas {
        assert_eq!(value["additionalProperties"],false);
        assert_eq!(value["properties"]["expected_registry_sha256"]["maxLength"],64);
        for (_,property) in value["properties"].as_object().unwrap() { assert!(property["maxLength"].as_u64().unwrap()<=96); }
    }
}

#[test]
fn joint196_mcp_installation_requires_operator_pins_and_production_off() {
    let good=Installation {schema:"hepta.weight.joint196-mcp-installation.research.v1".into(),
        registry_path:"/research/registry.json".into(),registry_bytes:100,registry_sha256:"a".repeat(64),production_enabled:false};
    if cfg!(all(target_os="linux",target_arch="x86_64")) { assert!(good.validate().is_ok()); }
    let mut bad=good.clone();bad.production_enabled=true;assert!(bad.validate().is_err());
    let mut bad=good.clone();bad.registry_path="/research/../registry.json".into();assert!(bad.validate().is_err());
    let mut bad=good.clone();bad.registry_bytes=registry::REGISTRY_CAP+1;assert!(bad.validate().is_err());
    let mut bad=good;bad.registry_sha256="A".repeat(64);assert!(bad.validate().is_err());
}

#[test]
fn joint196_mcp_registry_refuses_promotion_duplicates_and_unbound_terminal() {
    let (entry,_,_,_,_)=fixture();let good=registry_value(&entry);
    let reg=Registry::parse(&serde_json::to_vec(&good).unwrap()).unwrap();
    assert!(reg.entry("unknown").is_err());assert!(reg.entry("../caller").is_err());
    for field in ["quality_admission","production_enabled"] {
        let mut bad=good.clone();bad[field]=json!(true);assert!(Registry::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let mut bad=good.clone();bad["entries"].as_array_mut().unwrap().push(serde_json::to_value(&entry).unwrap());
    assert!(Registry::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
    let mut bad=good;bad["entries"][0]["owner_terminal"]["sha256"]=json!("f".repeat(64));
    assert!(Registry::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
}

#[test]
fn joint196_mcp_preparation_binds_full_pinned_files_and_original_patch_request() {
    let (entry,request,saved,terminal,_)=fixture();
    let loaded=registry::prepare_bytes(&entry,&request,&saved,&terminal).unwrap();
    assert_eq!(loaded.prepared.plan_sha256,entry.expected_plan_sha256);
    assert_eq!(loaded.prepared.patch_request.request_id,entry.expected_plan_sha256);
    assert_eq!(loaded.prepared.patch_request.expected_target_sha256,"2".repeat(64));
    assert_eq!(loaded.target_q[0],0.25f64.to_bits());
    assert_eq!(loaded.target_q.len(),147);
    assert_eq!(loaded.prepared.saved_value_binding["quality_admission"],false);
    assert!(registry::prepare_bytes(&entry,&request,b"changed",&terminal).is_err());
    assert!(registry::prepare_bytes(&entry,&request,&saved,b"changed").is_err());
    let mut bad=entry;bad.expected_plan_sha256="f".repeat(64);
    assert!(registry::prepare_bytes(&bad,&request,&saved,&terminal).is_err());
}

#[test]
fn joint196_mcp_linear_route_binds_origin_and_does_not_claim_radius() {
    let (entry,request,saved,terminal,rows)=fixture();
    let loaded=registry::prepare_bytes(&entry,&request,&saved,&terminal).unwrap();
    let batch=&entry.linear_batches[0];
    let out=registry::verify_registered_batch(&loaded,batch,&rows).unwrap();
    assert!(out.passed);assert!(!out.whole_design_coverage_checked);
    let mut bad=batch.clone();bad.compiler_sha256="e".repeat(64);
    assert!(registry::verify_registered_batch(&loaded,&bad,&rows).is_err());
    let mut bad=batch.clone();bad.first_row=10;
    assert!(registry::verify_registered_batch(&loaded,&bad,&rows).is_err());
    let mut bad=batch.clone();bad.family=plan::RowFamily::ParentRadius;
    assert!(registry::verify_registered_batch(&loaded,&bad,&rows).is_err());
    assert!(registry::verify_registered_batch(&loaded,batch,b"changed").is_err());
}

#[test]
fn joint196_mcp_qualified_host_core_is_byte_identical() {
    for (raw,pin) in [
        (include_bytes!("weight_joint196_plan.rs").as_slice(),"b56e7b9c9d0c8eb1a915cc89ccb3297186cc8638d45de5cf5005d351911eb443"),
        (include_bytes!("weight_joint196_plan_tests.rs").as_slice(),"a363fa8dead357b76a323271aecbb95df41d583ea2dba40955e1b2d7d53a324c"),
        (include_bytes!("weight_joint196_linear.rs").as_slice(),"a7c4616941731dc7412913ad2758c91af301475efb35d7362c1283a352684342"),
    ] { assert_eq!(registry::sha(raw),pin); }
}

#[test]
fn joint196_mcp_response_keeps_effect_and_quality_boundaries() {
    let raw=response("test",&"a".repeat(64),json!({"passed":true})).unwrap();
    let out:Value=serde_json::from_str(&raw).unwrap();
    for field in ["production_eligible","quality_admission","global_NDU_promotion"] { assert_eq!(out["route"][field],false); }
    for field in ["native_HIA_calls","model_calls","Actor_calls","DP_calls","optimizer_calls","owner_mutations"] { assert_eq!(out["route"][field],0); }
    assert!(response("test",&"a".repeat(64),json!("x".repeat(RESPONSE_CAP))).is_err());
}
