//! Planned pure tests only. No test in this file has been compiled or run.
use super::*;

fn d(ch: char) -> Digest32 {
    Digest32::parse(&ch.to_string().repeat(64)).unwrap()
}
fn base() -> EvidenceBinding {
    let h = d('1');
    EvidenceBinding {
        scope_id:h, principal_uid:1000, generation:h,
        parent_artifact:h, parent_canonical:h, parent_payload:h,
        candidate_artifact:h, candidate_canonical:h, candidate_payload:h,
        source_manifest:h, tensor_layout:h, feature_pipeline:h, evaluation_profile:h,
        target_contract:h, world_law_state_manifest:h, coverage_manifest:h,
        goal_recipe:h, verifier_manifest:h,
        storage:StorageDomain::Fit53GzipJson,
        evaluation:EvaluationDomain::RetainedNormalizedStoredGraphExactRational,
        profile_use:ProfileUse::RetainedOriginalEvaluation,
        evidence_kind:EvidenceKind::FixedStateObjective,
    }
}
fn word(s: &str) -> FiniteF64Word { FiniteF64Word::from_le_hex(s).unwrap() }
fn edit(index: u16) -> HeadEdit {
    HeadEdit { index, expected:word("0000000000000000"), replacement:word("000000000000f03f") }
}

#[test]
fn full_width_exact_little_endian() {
    assert_eq!(word("000000000000f03f").le_bytes(), 0x3ff0_0000_0000_0000u64.to_le_bytes());
    assert_eq!(word("0100000000000000").le_bytes(), 1u64.to_le_bytes());
}
#[test]
fn signed_zero_is_a_word_edit() {
    let plus=word("0000000000000000");
    let minus=word("0000000000000080");
    assert_ne!(plus, minus);
    validate_head_edits(HeadSupport::Belief49, &[HeadEdit { index:147,expected:plus,replacement:minus }]).unwrap();
}
#[test]
fn word_width_case_nonfinite_refused() {
    for s in ["0000803f","000000000000F03F","00000000000000000"] {
        assert_eq!(FiniteF64Word::from_le_hex(s), Err(Error::WordEncoding));
    }
    for s in ["000000000000f07f","000000000000f0ff","010000000000f87f"] {
        assert_eq!(FiniteF64Word::from_le_hex(s), Err(Error::NonfiniteWord));
    }
}
#[test]
fn hashes_remain_strings_with_roles() {
    assert_eq!(Digest32::parse(&"0".repeat(64)), Err(Error::ReservedZeroDigest));
    assert_eq!(Digest32::parse(&"A".repeat(64)), Err(Error::DigestEncoding));
    assert_eq!(Digest32::parse(&"1".repeat(63)), Err(Error::DigestEncoding));
    assert!(Digest32::parse(&"a".repeat(64)).is_ok());
}
#[test]
fn f64_container_never_becomes_existing_f32_tool_input() {
    assert!(!supported_domain(Capability::ExistingRustExactTensorPatch,
        StorageDomain::Fit53GzipJson, EvaluationDomain::OpaqueWordBytes));
    assert!(!supported_domain(Capability::ExistingRustF32Linear,
        StorageDomain::Fit53HeadF64Le4x49, EvaluationDomain::SequentialF32Linear));
    for s in [StorageDomain::SafetensorsF32,StorageDomain::SafetensorsF16,StorageDomain::SafetensorsBf16] {
        assert!(supported_domain(Capability::ExistingRustExactTensorPatch,s,EvaluationDomain::OpaqueWordBytes));
    }
}
#[test]
fn native_patch_requires_extracted_head_not_gzip() {
    assert!(!supported_domain(Capability::ResearchHiaF64WordPatch,
        StorageDomain::Fit53GzipJson,EvaluationDomain::OpaqueWordBytes));
    assert!(supported_domain(Capability::ResearchHiaF64WordPatch,
        StorageDomain::Fit53HeadF64Le4x49,EvaluationDomain::OpaqueWordBytes));
}
#[test]
fn metadata_match_grants_no_verdict_or_effect() {
    let b=base();
    let m=admit_metadata_match(Capability::ResearchRetainedFit53Transaction,&b,&b).unwrap();
    assert!(!m.grants_execution_authority());
    assert!(!m.grants_scientific_pass());
}
#[test]
fn semantic_fields_cannot_cross_join() {
    let a=base();
    let mut mutations=Vec::new();
    macro_rules! change { ($field:ident) => {{
        let mut b=a.clone(); b.$field=d('2'); mutations.push(b);
    }}; }
    change!(scope_id); change!(generation); change!(parent_artifact);
    change!(parent_canonical); change!(parent_payload); change!(candidate_artifact);
    change!(candidate_canonical); change!(candidate_payload); change!(source_manifest);
    change!(tensor_layout); change!(feature_pipeline); change!(evaluation_profile);
    change!(target_contract); change!(world_law_state_manifest); change!(coverage_manifest);
    change!(goal_recipe); change!(verifier_manifest);
    let mut b=a.clone(); b.principal_uid=1001; mutations.push(b);
    for b in mutations {
        assert_eq!(admit_metadata_match(Capability::ResearchRetainedFit53Transaction,&a,&b),
            Err(Error::BindingMismatch));
    }
}
#[test]
fn raw_normalized_and_q32_values_are_distinct_objects() {
    let a=base();
    for domain in [EvaluationDomain::OrderedRawStoredF64Dag,
        EvaluationDomain::Q32StoredSubstochasticEnclosure,EvaluationDomain::SequentialF32Linear] {
        let mut b=a.clone(); b.evaluation=domain;
        assert_eq!(admit_metadata_match(Capability::ResearchRetainedFit53Transaction,&a,&b),
            Err(Error::BindingMismatch));
    }
}
#[test]
fn new_execution_or_forward_cannot_impersonate_retained_objective() {
    let mut b=base();
    b.profile_use=ProfileUse::NewEvaluation;
    assert_eq!(admit_metadata_match(Capability::ResearchRetainedFit53Transaction,&b,&b),
        Err(Error::UnsupportedNumericDomain));
    let mut b=base();
    b.evidence_kind=EvidenceKind::OriginalFullForward;
    assert_eq!(admit_metadata_match(Capability::ResearchRetainedFit53Transaction,&b,&b),
        Err(Error::UnsupportedNumericDomain));
}
#[test]
fn physical_support_edges() {
    validate_head_edits(HeadSupport::ContinuationQ147,&[edit(0),edit(146)]).unwrap();
    validate_head_edits(HeadSupport::Belief49,&[edit(147),edit(195)]).unwrap();
    assert_eq!(validate_head_edits(HeadSupport::ContinuationQ147,&[edit(147)]),
        Err(Error::EditOutsideSupport));
    assert_eq!(validate_head_edits(HeadSupport::Belief49,&[edit(146)]),
        Err(Error::EditOutsideSupport));
    assert_eq!(validate_head_edits(HeadSupport::JointHead196,&[edit(196)]),
        Err(Error::EditOutsideSupport));
}
#[test]
fn duplicate_unsorted_empty_noop_refused() {
    assert_eq!(validate_head_edits(HeadSupport::JointHead196,&[]),Err(Error::EditCount));
    assert_eq!(validate_head_edits(HeadSupport::JointHead196,&[edit(1),edit(1)]),Err(Error::EditOrder));
    assert_eq!(validate_head_edits(HeadSupport::JointHead196,&[edit(2),edit(1)]),Err(Error::EditOrder));
    let w=word("000000000000f03f");
    assert_eq!(validate_head_edits(HeadSupport::JointHead196,&[HeadEdit{index:0,expected:w,replacement:w}]),
        Err(Error::NoChangeRecord));
}
#[test]
fn upper_abi_bits_survive() {
    assert_eq!(classify_return(4u64<<32,800),Ok(NativeReturn::Refused{raw_code:4u64<<32}));
    assert_eq!(classify_return(1u64<<32,800),Ok(NativeReturn::Refused{raw_code:1u64<<32}));
    assert_eq!(classify_return(0,800),Ok(NativeReturn::Refused{raw_code:0}));
    assert_eq!(classify_return(800,800),Ok(NativeReturn::Complete{bytes:800}));
}
#[test]
fn expected_extent_comes_from_contract() {
    assert_eq!(classify_return(1568,1568),Ok(NativeReturn::Complete{bytes:1568}));
    assert_eq!(classify_return(16408,16408),Ok(NativeReturn::Complete{bytes:16408}));
    assert_eq!(classify_return(0,0),Err(Error::OutputExtent));
    assert_eq!(classify_return(1000000,1000000),Err(Error::OutputExtent));
}
