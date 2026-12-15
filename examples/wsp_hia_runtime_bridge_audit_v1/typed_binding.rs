//! Proposed metadata/word boundary for a future WSP owner integration.
//! Source only: not compiled, imported, executed, or registered in Runtime.
//! No filesystem, loader, FFI call, floating operation, model, solver, or authority.
//! Existing frozen research modules and Runtime interfaces remain unchanged.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest32([u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    DigestEncoding, ReservedZeroDigest, UnsupportedNumericDomain,
    BindingMismatch, WordEncoding, NonfiniteWord, EditCount,
    EditOrder, EditOutsideSupport, NoChangeRecord, OutputExtent,
}

fn nibble(c: u8) -> Result<u8, Error> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::WordEncoding),
    }
}

impl Digest32 {
    /// JSON wire: exactly 64 lowercase hexadecimal characters, never a number.
    /// Zero is reserved for absent identity and is refused at this boundary.
    pub fn parse(s: &str) -> Result<Self, Error> {
        if s.len() != 64 { return Err(Error::DigestEncoding); }
        let mut out = [0u8; 32];
        for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
            out[i] = nibble(pair[0]).map_err(|_| Error::DigestEncoding)? * 16
                + nibble(pair[1]).map_err(|_| Error::DigestEncoding)?;
        }
        if out.iter().all(|b| *b == 0) { return Err(Error::ReservedZeroDigest); }
        Ok(Self(out))
    }
    pub fn bytes(self) -> [u8; 32] { self.0 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageDomain {
    SafetensorsF32, SafetensorsF16, SafetensorsBf16,
    Fit53GzipJson, Fit53HeadF64Le4x49,
    ExplicitF64DagJson, ExplicitF64WitnessLe, Q32BranchDagPacketV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvaluationDomain {
    OpaqueWordBytes,
    SequentialF32Linear,
    OrderedRawStoredF64Dag,
    FixedContinuationExactBinary64Units,
    RetainedNormalizedStoredGraphExactRational,
    RetainedF64MachineForward,
    Q32StoredSubstochasticEnclosure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    ExistingRustExactTensorPatch,
    ExistingRustF32Linear,
    ExistingRustOrderedF64Bellman,
    ExistingRustExactContinuation,
    ResearchRetainedFit53Transaction,
    ResearchRetainedFit53Forward,
    ResearchHiaF64WordPatch,
    ResearchHiaQ32BranchDag,
}

/// An explicit mathematical-domain mapping. No cast or reinterpretation exists.
pub fn supported_domain(
    capability: Capability, storage: StorageDomain, evaluation: EvaluationDomain,
) -> bool {
    use Capability::*;
    use EvaluationDomain::*;
    use StorageDomain::*;
    match capability {
        ExistingRustExactTensorPatch =>
            matches!(storage, SafetensorsF32 | SafetensorsF16 | SafetensorsBf16)
            && evaluation == OpaqueWordBytes,
        ExistingRustF32Linear =>
            storage == SafetensorsF32 && evaluation == SequentialF32Linear,
        ExistingRustOrderedF64Bellman =>
            storage == ExplicitF64DagJson && evaluation == OrderedRawStoredF64Dag,
        ExistingRustExactContinuation =>
            storage == ExplicitF64WitnessLe && evaluation == FixedContinuationExactBinary64Units,
        ResearchRetainedFit53Transaction =>
            storage == Fit53GzipJson
            && evaluation == RetainedNormalizedStoredGraphExactRational,
        ResearchRetainedFit53Forward =>
            storage == Fit53GzipJson && evaluation == RetainedF64MachineForward,
        ResearchHiaF64WordPatch =>
            storage == Fit53HeadF64Le4x49 && evaluation == OpaqueWordBytes,
        ResearchHiaQ32BranchDag =>
            storage == Q32BranchDagPacketV1 && evaluation == Q32StoredSubstochasticEnclosure,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileUse { NoNumericalEvaluation, RetainedOriginalEvaluation, NewEvaluation }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    ArtifactTransformation, OriginalFullForward, FixedStateObjective,
    Q32Interval, FixedContinuationCertificate, LinearOutput, OrderedDagValues,
}

/// Every digest names a role; comparing only a generic "sha256" is insufficient.
/// evaluation_profile is the profile that produced scientific evidence.
/// It is NOT the current adapter process/FFI host profile.
/// Parent/candidate and coverage are mandatory even for a same-format join.
/// Fields not applicable to a capability use a pinned typed-NA manifest digest,
/// never zero, omission, an empty string, or a caller-invented PASS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceBinding {
    pub scope_id: Digest32,
    pub principal_uid: u32,
    pub generation: Digest32,
    pub parent_artifact: Digest32,
    pub parent_canonical: Digest32,
    pub parent_payload: Digest32,
    pub candidate_artifact: Digest32,
    pub candidate_canonical: Digest32,
    pub candidate_payload: Digest32,
    pub source_manifest: Digest32,
    pub tensor_layout: Digest32,
    pub feature_pipeline: Digest32,
    pub evaluation_profile: Digest32,
    pub target_contract: Digest32,
    pub world_law_state_manifest: Digest32,
    pub coverage_manifest: Digest32,
    pub goal_recipe: Digest32,
    pub verifier_manifest: Digest32,
    pub storage: StorageDomain,
    pub evaluation: EvaluationDomain,
    pub profile_use: ProfileUse,
    pub evidence_kind: EvidenceKind,
}

/// A match is deliberately incapable of representing scientific PASS or authority.
/// The owner must separately verify source provenance, claim truth, complete
/// coverage, the actual candidate, prior request/job identity and effect admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingMatch(());
impl BindingMatch {
    pub fn grants_execution_authority(self) -> bool { false }
    pub fn grants_scientific_pass(self) -> bool { false }
}

pub fn admit_metadata_match(
    capability: Capability, expected: &EvidenceBinding, observed: &EvidenceBinding,
) -> Result<BindingMatch, Error> {
    if !supported_domain(capability, expected.storage, expected.evaluation) {
        return Err(Error::UnsupportedNumericDomain);
    }
    let claim_matches = match capability {
        Capability::ExistingRustExactTensorPatch | Capability::ResearchHiaF64WordPatch =>
            expected.evidence_kind == EvidenceKind::ArtifactTransformation
            && expected.profile_use == ProfileUse::NoNumericalEvaluation,
        Capability::ExistingRustF32Linear =>
            expected.evidence_kind == EvidenceKind::LinearOutput
            && expected.profile_use == ProfileUse::NewEvaluation,
        Capability::ExistingRustOrderedF64Bellman =>
            expected.evidence_kind == EvidenceKind::OrderedDagValues
            && expected.profile_use == ProfileUse::NewEvaluation,
        Capability::ExistingRustExactContinuation =>
            expected.evidence_kind == EvidenceKind::FixedContinuationCertificate
            && expected.profile_use == ProfileUse::NewEvaluation,
        Capability::ResearchRetainedFit53Transaction =>
            expected.evidence_kind == EvidenceKind::FixedStateObjective
            && expected.profile_use == ProfileUse::RetainedOriginalEvaluation,
        Capability::ResearchRetainedFit53Forward =>
            expected.evidence_kind == EvidenceKind::OriginalFullForward
            && expected.profile_use == ProfileUse::RetainedOriginalEvaluation,
        Capability::ResearchHiaQ32BranchDag =>
            expected.evidence_kind == EvidenceKind::Q32Interval
            && expected.profile_use == ProfileUse::NewEvaluation,
    };
    if !claim_matches { return Err(Error::UnsupportedNumericDomain); }
    if expected != observed { return Err(Error::BindingMismatch); }
    Ok(BindingMatch(()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FiniteF64Word(u64);
impl FiniteF64Word {
    /// Exact little-endian byte spelling, not conventional big-endian bit hex.
    /// The private constructor prevents a JSON numeric u64 or an f64 cast.
    pub fn from_le_hex(s: &str) -> Result<Self, Error> {
        if s.len() != 16 { return Err(Error::WordEncoding); }
        let mut b = [0u8; 8];
        for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
            b[i] = nibble(pair[0])? * 16 + nibble(pair[1])?;
        }
        let word = u64::from_le_bytes(b);
        if word & 0x7ff0_0000_0000_0000 == 0x7ff0_0000_0000_0000 {
            return Err(Error::NonfiniteWord);
        }
        Ok(Self(word))
    }
    pub fn le_bytes(self) -> [u8; 8] { self.0.to_le_bytes() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadSupport { ContinuationQ147, Belief49, JointHead196 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadEdit {
    pub index: u16,
    pub expected: FiniteF64Word,
    pub replacement: FiniteF64Word,
}

/// Only a plan-shape check. Actual expected-old matching and full parent/candidate
/// identities remain required before a kernel call. Inverse order is not reordered.
pub fn validate_head_edits(support: HeadSupport, edits: &[HeadEdit]) -> Result<(), Error> {
    if edits.is_empty() || edits.len() > 196 { return Err(Error::EditCount); }
    let (start, end) = match support {
        HeadSupport::ContinuationQ147 => (0u16, 147u16),
        HeadSupport::Belief49 => (147u16, 196u16),
        HeadSupport::JointHead196 => (0u16, 196u16),
    };
    let mut previous = None;
    for edit in edits {
        if edit.index < start || edit.index >= end { return Err(Error::EditOutsideSupport); }
        if previous.is_some_and(|p| edit.index <= p) { return Err(Error::EditOrder); }
        if edit.expected == edit.replacement { return Err(Error::NoChangeRecord); }
        previous = Some(edit.index);
    }
    Ok(())
}

/// Frozen foreign-buffer wrapper status is full RAX/u64, even when the HIA
/// source-level scalar return is called u32. ABI errors can use bits above 31.
/// These aliases do not load or call any native image.
pub type HiaThreeBufferEntry =
    unsafe extern "C" fn(*const u8, u64, *const u8, u64, *mut u8, u64) -> u64;
pub type HiaTwoBufferEntry =
    unsafe extern "C" fn(*const u8, u64, *mut u8, u64) -> u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeReturn {
    Complete { bytes: u64 },
    Refused { raw_code: u64 },
}

/// Output count is supplied by the already validated ABI/packet, never by the
/// returned status. No upper-bit truncation, errno conversion or implicit success.
pub fn classify_return(raw: u64, expected_bytes: u64) -> Result<NativeReturn, Error> {
    // Maximum currently proposed Q32 output: 24 + 1024*16 bytes.
    // Controller 800 and fit53 word-patch 1568 are included.
    if expected_bytes == 0 || expected_bytes > 16_408 { return Err(Error::OutputExtent); }
    if raw == expected_bytes { Ok(NativeReturn::Complete { bytes: raw }) }
    else { Ok(NativeReturn::Refused { raw_code: raw }) }
}

#[cfg(test)]
#[path = "typed_binding_tests.rs"]
mod tests;
