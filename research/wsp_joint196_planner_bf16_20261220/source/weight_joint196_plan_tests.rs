// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;

fn fixture() -> (PlanParams, ApprovedEvidence, Vec<u8>) {
    let before = vec![0_u8; HEAD_BYTES];
    let mut after = before.clone();
    after[146*8..147*8].copy_from_slice(&0.125_f64.to_bits().to_le_bytes());
    let d = "a".repeat(64);
    let value = br#"{"fixed_artificial_saved_evidence":true}"#.to_vec();
    let approved = ApprovedEvidence {
        key:"synthetic-evidence".into(),result_sha256:sha(&value),
        source_baseline_sha256:"1".repeat(64),target_candidate_sha256:"2".repeat(64),
        design_sha256:d.clone(),fixed_upstream_sha256:"3".repeat(64),
        fixed_belief_sha256:sha(&before[Q_WORDS*8..]),
        evaluator_sha256:"4".repeat(64),owner_terminal_sha256:"5".repeat(64),
        record_scope:"synthetic-identity-only".into(),
        evaluated_world_manifest_sha256:"b".repeat(64),
        transition_law_contract_sha256:"c".repeat(64),
        evaluated_worlds:1,evaluated_states:5,exposed_finite_design_only:true,
    };
    let p = PlanParams {
        schema:"hepta.weight.joint196.traceable-plan-request.v1".into(),
        source_path:"/authorized/source.json.gz".into(),
        target_path:"/authorized/target.json.gz".into(),
        source_gzip_sha256:approved.source_baseline_sha256.clone(),
        target_gzip_sha256:approved.target_candidate_sha256.clone(),
        source_head_sha256:sha(&before),target_head_sha256:sha(&after),
        source_head_le_hex:bytes_hex(&before),target_head_le_hex:bytes_hex(&after),
        source_non_q_raw_sha256:"6".repeat(64),target_non_q_raw_sha256:"6".repeat(64),
        fixed_upstream_sha256:approved.fixed_upstream_sha256.clone(),
        fixed_belief_sha256:approved.fixed_belief_sha256.clone(),
        design_sha256:d.clone(),problem_sha256:"0".repeat(64),protocol_sha256:"7".repeat(64),
        constraint_bindings:[
            RowFamily::ReferenceValueComparison,RowFamily::ProtectedPathComparison,
            RowFamily::TargetActionComparison,RowFamily::BeliefTrust,RowFamily::ParentRadius,
        ].into_iter().map(|family| ConstraintBinding {
            family,manifest_sha256:"8".repeat(64),compiler_sha256:"9".repeat(64),
            rows:1,input_design_sha256:d.clone(),arithmetic_contract_sha256:"b".repeat(64)
        }).collect(),
        state_witnesses:vec![
            StateWitness {state_key:"world-0/state-4".into(),hidden_row_sha256:"c".repeat(64),
                legal_mask:63,required_action:3,role:"target".into(),
                law_manifest_sha256:"d".repeat(64),path_evidence_sha256:"e".repeat(64)},
            StateWitness {state_key:"world-0/state-0".into(),hidden_row_sha256:"f".repeat(64),
                legal_mask:63,required_action:1,role:"protected_path".into(),
                law_manifest_sha256:"d".repeat(64),path_evidence_sha256:"e".repeat(64)},
        ],
        squared_q_step:f64_gzip::SquaredBudget {numerator_hex:"1".into(),denominator_hex:"1".into()},
        saved_value_evidence_key:approved.key.clone(),
    };
    (p,approved,value)
}
#[test]
fn joint196_plan_catalog_separates_q_belief_and_upstream() {
    let c=catalog();
    assert_eq!(c["editable_rows"][2]["range"],json!([98,147]));
    assert_eq!(c["protected_row"]["range"],json!([147,196]));
    assert_eq!(c["first_passage_or_latent_reset_implemented"],false);
    assert_eq!(c["native_solver"],false);
}
#[test]
fn joint196_plan_builds_original_owner_request_and_exact_bias_edit() {
    let (p,a,v)=fixture();let plan=prepare(p,&a,&v).unwrap();
    assert_eq!(plan.changes.len(),1);
    assert_eq!(plan.changes[0].flat_head_index,146);
    assert_eq!(plan.changes[0].tensor,"network.b2");
    assert_eq!(plan.changes[0].action,"REPAIR");
    assert_eq!(plan.patch_request.request_id,plan.plan_sha256);
    assert_eq!(plan.patch_request.expected_source_sha256,a.source_baseline_sha256);
    assert_eq!(plan.patch_request.expected_target_sha256,a.target_candidate_sha256);
    assert_eq!(plan.patch_request.problem_sha256,"0".repeat(64));
    assert_eq!(plan.saved_value_binding["quality_admission"],false);
    assert_eq!(plan.saved_value_binding["global_NDU_promotion"],false);
    assert_eq!(plan.verification_boundary["constraint_rows_recomputed_here"],false);
}
#[test]
fn joint196_plan_protects_literal_negative_zero_belief() {
    let (mut p,a,v)=fixture();
    let (mut raw,_)=exact_head(&p.target_head_le_hex).unwrap();
    raw[195*8..196*8].copy_from_slice(&(-0.0_f64).to_bits().to_le_bytes());
    p.target_head_sha256=sha(&raw);p.target_head_le_hex=bytes_hex(&raw);
    assert!(prepare(p,&a,&v).is_err());
}
#[test]
fn joint196_plan_rejects_head_finiteness_length_and_identity_mismatches() {
    let (p,a,v)=fixture();
    let mut short=p.clone();short.source_head_le_hex.pop();
    assert!(prepare(short,&a,&v).is_err());
    let mut wrong=p.clone();wrong.source_head_sha256="0".repeat(64);
    assert!(prepare(wrong,&a,&v).is_err());
    let mut nonfinite=p;
    let (mut raw,_)=exact_head(&nonfinite.target_head_le_hex).unwrap();
    raw[0..8].copy_from_slice(&f64::INFINITY.to_bits().to_le_bytes());
    nonfinite.target_head_sha256=sha(&raw);nonfinite.target_head_le_hex=bytes_hex(&raw);
    assert!(prepare(nonfinite,&a,&v).is_err());
}
#[test]
fn joint196_plan_rejects_cross_candidate_design_or_evidence_rebinding() {
    let (p,a,v)=fixture();
    for field in 0..4 {
        let mut changed=a.clone();
        match field {
            0=>changed.target_candidate_sha256="0".repeat(64),
            1=>changed.source_baseline_sha256="0".repeat(64),
            2=>changed.design_sha256="0".repeat(64),
            _=>changed.fixed_upstream_sha256="0".repeat(64),
        }
        assert!(prepare(p.clone(),&changed,&v).is_err());
    }
    let mut global=a.clone();global.exposed_finite_design_only=false;
    assert!(prepare(p.clone(),&global,&v).is_err());
    assert!(prepare(p,&a,b"changed saved bytes").is_err());
}
#[test]
fn joint196_plan_rejects_illegal_duplicate_target_and_missing_constraints() {
    let (p,a,v)=fixture();
    let mut bad=p.clone();bad.state_witnesses[0].legal_mask=1;
    assert!(prepare(bad,&a,&v).is_err());
    let mut bad=p.clone();bad.state_witnesses.push(bad.state_witnesses[0].clone());
    assert!(prepare(bad,&a,&v).is_err());
    let mut bad=p.clone();bad.constraint_bindings.pop();
    assert!(prepare(bad,&a,&v).is_err());
    let mut bad=p;bad.constraint_bindings[0].input_design_sha256="0".repeat(64);
    assert!(prepare(bad,&a,&v).is_err());
}
#[test]
fn joint196_plan_id_commits_path_and_constraint_origin() {
    let (p,a,v)=fixture();let base=prepare(p.clone(),&a,&v).unwrap();
    let mut other=p.clone();other.state_witnesses[1].path_evidence_sha256="0".repeat(64);
    assert_ne!(prepare(other,&a,&v).unwrap().plan_sha256,base.plan_sha256);
    let mut other=p;other.constraint_bindings[0].manifest_sha256="0".repeat(64);
    assert_ne!(prepare(other,&a,&v).unwrap().plan_sha256,base.plan_sha256);
}
#[test]
fn joint196_inverse_requires_exact_original_owner_subject() {
    let (p,a,v)=fixture();let plan=prepare(p,&a,&v).unwrap();
    let subject=json!({
        "schema":"hepta.weight.gzip-f64-evaluation-subject.v1",
        "artifact_id":format!("wg64_{}","d".repeat(64)),
        "source_sha256":plan.patch_request.expected_source_sha256,
        "target_sha256":plan.patch_request.expected_target_sha256,
        "head196_sha256":plan.patch_request.expected_target_head_sha256,
        "original_r3_sha256":plan.patch_request.expected_source_sha256,
        "generation":1,"restoration_of":null,"all_non_q_raw_values_unchanged":true,
        "complete_head_verified":true,"source_modified":false,
        "incumbent_pointer_modified":false,"production_eligible":false
    });
    let raw=serde_json::to_vec(&subject).unwrap();
    let inverse=bind_inverse(&plan,&raw,&sha(&raw)).unwrap();
    assert_eq!(inverse.artifact_id,subject["artifact_id"].as_str().unwrap());
    assert!(bind_inverse(&plan,&raw,&"0".repeat(64)).is_err());
    let mut wrong=subject;wrong["target_sha256"]=json!("f".repeat(64));
    let raw=serde_json::to_vec(&wrong).unwrap();
    assert!(bind_inverse(&plan,&raw,&sha(&raw)).is_err());
}

