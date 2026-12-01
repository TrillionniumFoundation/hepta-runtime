// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One framed observation of five actual combined-profile source graphs.
//! This binary never accepts H, logits, edges, a plan or a value certificate.

use anyhow::{ensure, Context, Result};
use hepta_renewal_exact_envelope_research::complete_graph::{generate_until, GraphParams};
use hepta_renewal_exact_envelope_research::core::numeric_profile::{
    math_source_sha256, NumericProfile,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

const MAGIC: &[u8; 8] = b"RCG235V2";
const FITS: [u32; 5] = [11, 23, 37, 53, 71];
const REQUEST_CAP: usize = 6 << 20;
const FRAME_CAP: usize = 4 << 20;
const RESPONSE_CAP: usize = 16 << 20;
const PROFILE: NumericProfile = NumericProfile::FusedTanhExp235V2;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    fit: u32,
    world_index: u32,
    expected_rows: usize,
    params: GraphParams,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    scope: String,
    input_commitment_sha256: String,
    expected_probe_source_sha256: String,
    expected_math_source_sha256: String,
    cases: Vec<Case>,
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn probe_source_sha256() -> String {
    let mut state = Sha256::new();
    state.update(b"hepta.combined-v2-five-graph-observer-source.v1\0");
    for (name, bytes) in [
        ("src/main.rs", include_bytes!("main.rs").as_slice()),
        ("Cargo.toml", include_bytes!("../Cargo.toml").as_slice()),
    ] {
        state.update((name.len() as u64).to_le_bytes());
        state.update(name.as_bytes());
        state.update((bytes.len() as u64).to_le_bytes());
        state.update(bytes);
    }
    format!("{:x}", state.finalize())
}

fn mxcsr() -> Result<u32> {
    hepta_renewal_exp235_terminal::admitted_mxcsr().map_err(|error| anyhow::anyhow!(error))
}

fn description() -> Value {
    json!({
        "schema":"hepta.combined-v2-probe-description.v1",
        "graph_profile":PROFILE.graph_profile(),
        "probe_source_sha256":probe_source_sha256(),
        "math_source_sha256":math_source_sha256(),
        "request_cap":REQUEST_CAP,"frame_cap":FRAME_CAP,"response_cap":RESPONSE_CAP,
        "graphs_in_description":0,"hidden_forwards_in_description":0,
        "head_forwards_in_description":0,"dp_calls":0,
        "source_hash_is_not_binary_attestation":true
    })
}

struct Output {
    file: File,
    written: usize,
}

impl Output {
    fn new() -> Result<Self> {
        // The authenticated Python owner supplies a private regular stdout file.
        let file = File::from(unsafe { BorrowedFd::borrow_raw(1) }.try_clone_to_owned()?);
        ensure!(file.metadata()?.is_file(), "retained regular stdout required");
        let mut answer = Self { file, written: 0 };
        answer.file.write_all(MAGIC)?;
        answer.file.sync_all()?;
        answer.written = MAGIC.len();
        Ok(answer)
    }

    fn emit(&mut self, kind: u8, value: &Value) -> Result<()> {
        let bytes = serde_json::to_vec(value)?;
        ensure!(bytes.len() <= FRAME_CAP, "one returned frame cap");
        let length = 1 + 8 + 32 + bytes.len();
        ensure!(self.written + length <= RESPONSE_CAP, "complete response cap");
        self.file.write_all(&[kind])?;
        self.file.write_all(&(bytes.len() as u64).to_le_bytes())?;
        self.file.write_all(&Sha256::digest(&bytes))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.written += length;
        Ok(())
    }
}

#[derive(Default)]
struct Prefix {
    calls_attempted: usize,
    calls_returned: usize,
    graphs_retained: usize,
    returned_work: Vec<Value>,
    active_fit: Option<u32>,
    mode_before: Option<u32>,
}

fn study(output: &mut Output, prefix: &mut Prefix, started: Instant) -> Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin().take((REQUEST_CAP + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty() && bytes.len() <= REQUEST_CAP, "whole bounded request");
    let request: Request = serde_json::from_slice(&bytes).context("request schema")?;
    ensure!(request.schema == "hepta.combined-v2-five-graph-request.v1", "request identity");
    ensure!(matches!(request.scope.as_str(), "ORIGINAL_FIVE_GEN0_V2" | "PUBLIC_OWNER_ONLY"), "scope");
    ensure!(digest(&request.input_commitment_sha256), "whole input commitment");
    ensure!(request.expected_probe_source_sha256 == probe_source_sha256(), "probe source commitment");
    ensure!(request.expected_math_source_sha256 == math_source_sha256(), "math source commitment");
    ensure!(request.cases.len() == FITS.len(), "five cases, no subset substitution");
    // Every source string and expected identity is checked before the first graph.
    for (case, fit) in request.cases.iter().zip(FITS) {
        ensure!(case.fit == fit && (1..=8192).contains(&case.expected_rows), "fixed fit order / row cap");
        ensure!(case.params.profile == PROFILE.graph_profile(), "explicit combined profile");
        ensure!(case.params.checkpoint_json.len() <= 1 << 20 && case.params.public_json.len() <= 16 << 10,
                "source byte caps");
        ensure!(digest(&case.params.expected_checkpoint_sha256) && digest(&case.params.expected_public_sha256),
                "source digest syntax");
        ensure!(hash(case.params.checkpoint_json.as_bytes()) == case.params.expected_checkpoint_sha256
            && hash(case.params.public_json.as_bytes()) == case.params.expected_public_sha256,
            "whole five-source barrier");
    }
    prefix.mode_before = Some(mxcsr()?);
    output.emit(1, &json!({
        "schema":"hepta.combined-v2-admitted.v1","request_sha256":hash(&bytes),
        "input_commitment_sha256":request.input_commitment_sha256,
        "source":description(),"mxcsr_before":prefix.mode_before,
        "all_five_source_bytes_admitted":true,"scope":request.scope
    }))?;
    let deadline = started + Duration::from_secs(38);
    for (ordinal, case) in request.cases.iter().enumerate() {
        ensure!(Instant::now() < deadline, "shared five-graph deadline");
        prefix.active_fit = Some(case.fit);
        prefix.calls_attempted += 1;
        output.emit(2, &json!({"fit":case.fit,"ordinal":ordinal,"world_index":case.world_index,
            "call_attempt":prefix.calls_attempted,"returned_before":prefix.calls_returned}))?;
        let graph = generate_until(&case.params, deadline)?;
        prefix.calls_returned += 1;
        prefix.returned_work.push(serde_json::to_value(graph.work())?);
        let mode_after = mxcsr();
        let identity = graph.identity();
        let content = serde_json::to_vec(&(
            identity.profile, &identity.checkpoint_sha256, &identity.public_sha256,
            identity.score_arithmetic, identity.encoder_arithmetic, graph.nodes(),
        ))?;
        let content_hash_recomputed = hash(&content) == identity.content_sha256;
        // Preserve the full successful return before checking the expected result.
        output.emit(3, &json!({"fit":case.fit,"ordinal":ordinal,"world_index":case.world_index,
            "graph":graph,"mxcsr_after_graph":mode_after.as_ref().ok(),
            "content_hash_recomputed":content_hash_recomputed}))?;
        prefix.graphs_retained += 1;
        mode_after?;
        ensure!(content_hash_recomputed, "typed graph content hash recomputation");
        ensure!(graph.identity().fit == case.fit && graph.nodes().len() == case.expected_rows,
                "returned source fit and full expected graph size");
        ensure!(graph.identity().profile == PROFILE.graph_profile()
            && graph.identity().numeric_math_source_sha256.as_deref() == Some(request.expected_math_source_sha256.as_str()),
            "returned explicit source profile");
        ensure!(graph.work().raw4_words_retained == 4 * graph.nodes().len()
            && graph.identity().raw4_f64_le_sha256.is_some()
            && graph.nodes().iter().all(|node| node.raw4_f64_le_words.is_some()),
            "all actual raw4 words retained");
        prefix.active_fit = None;
    }
    ensure!(Instant::now() < deadline, "final native shared deadline");
    output.emit(4, &json!({
        "schema":"hepta.combined-v2-native-completion.v1","complete":true,
        "graph_calls_attempted":prefix.calls_attempted,"graph_calls_returned":prefix.calls_returned,
        "graphs_retained":prefix.graphs_retained,"returned_work":prefix.returned_work,
        "mxcsr_after":mxcsr()?,"wall_seconds_before_final_frame":started.elapsed().as_secs_f64(),
        "unreturned_graph_work_unknown":false,"dp_calls":0,"optimizer_calls":0,
        "gradients":0,"weight_writes":0,"quality":false,"adoption":false
    }))?;
    Ok(())
}

fn main() -> Result<()> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if arguments.as_slice() == ["--describe"] {
        println!("{}", description());
        return Ok(());
    }
    ensure!(arguments.is_empty(), "no runtime option or profile override");
    let started = Instant::now();
    let mut output = Output::new()?;
    let mut prefix = Prefix::default();
    if let Err(error) = study(&mut output, &mut prefix, started) {
        let message = format!("{error:#}");
        let failure = json!({
            "schema":"hepta.combined-v2-native-failure.v1","complete":false,
            "error_sha256":hash(message.as_bytes()),"active_fit":prefix.active_fit,
            "graph_calls_attempted":prefix.calls_attempted,"graph_calls_returned":prefix.calls_returned,
            "graphs_retained":prefix.graphs_retained,"returned_work":prefix.returned_work,
            "unreturned_graph_work_unknown":prefix.calls_attempted > prefix.calls_returned,
            "returned_graph_bytes_may_be_incomplete":prefix.calls_returned > prefix.graphs_retained,
            "wall_seconds_prefix":started.elapsed().as_secs_f64(),"no_retry":true
        });
        // An IO failure can also prevent this final frame; the outer owner retains raw bytes.
        let _ = output.emit(5, &failure);
        eprintln!("combined-v2 graph attempt failed; error_sha256={}", hash(message.as_bytes()));
        std::process::exit(1);
    }
    Ok(())
}
