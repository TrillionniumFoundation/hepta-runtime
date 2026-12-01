// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only original-event qualification of the unchanged incremental DP kernel.
//! This binary authenticates its input bytes, not original model/source authority.
use anyhow::{ensure, Context, Result};
use hepta_renewal_affine_ray_envelope_research::{
    IncrementalEngine, OrderedEdge, OrderedGraph, Work,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

const EXPECTED_CELLS: [usize; 4] = [315, 991, 315, 958];
const TOTAL_STATES: usize = 14413;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    order: Vec<usize>,
    initial: usize,
    legal: Vec<u8>,
    terminal_words: Vec<[u64; 6]>,
    edges: Vec<[Vec<(u64, usize, u64)>; 3]>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    world: usize,
    value_changes: Vec<(usize, String, String)>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    index: usize,
    lo: u64,
    hi: u64,
    mask_changes: Vec<(usize, u8, u8)>,
    world_updates: Vec<Update>,
    initial_words: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ray {
    index: usize,
    lo: u64,
    hi: u64,
    offsets: Vec<usize>,
    parent_masks: Vec<u8>,
    parent_value_words: Vec<u64>,
    events: Vec<Event>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    graphs: Vec<Graph>,
    rays: Vec<Ray>,
}

fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}
fn sha(raw: &[u8]) -> String {
    hex(&Sha256::digest(raw))
}
fn word(v: f64) -> String {
    hex(&v.to_le_bytes())
}
fn save(path: &Path, value: &Value) -> Result<()> {
    let mut raw = serde_json::to_vec_pretty(value)?;
    raw.push(b'\n');
    ensure!(raw.len() <= 4 * 1024 * 1024, "bounded result");
    let mut out = OpenOptions::new().write(true).create_new(true).open(path)?;
    out.write_all(&raw)?;
    out.sync_all()?;
    Ok(())
}
#[cfg(target_arch = "x86_64")]
fn mode() -> Result<u32> {
    let mut value = 0_u32;
    unsafe {
        std::arch::asm!("stmxcsr [{0}]", in(reg) &mut value, options(nostack, preserves_flags));
    }
    ensure!(value & 0xffc0 == 0x1f80, "RN, gradual, no DAZ, masked exceptions");
    Ok(value)
}
#[cfg(not(target_arch = "x86_64"))]
fn mode() -> Result<u32> {
    anyhow::bail!("this qualification requires x86_64");
}
fn source_sha() -> String {
    let mut digest = Sha256::new();
    digest.update(b"hepta.original-event-incremental-probe.v1\0");
    for (name, bytes) in [
        ("src/bin/native_incremental_probe.rs", include_bytes!("native_incremental_probe.rs").as_slice()),
        ("src/incremental.rs", include_bytes!("../incremental.rs").as_slice()),
        ("src/lib.rs", include_bytes!("../lib.rs").as_slice()),
        ("src/enclosure.rs", include_bytes!("../enclosure.rs").as_slice()),
        ("src/joint.rs", include_bytes!("../joint.rs").as_slice()),
        ("src/mcp/weight_semantic/fixed_dyadic.rs", include_bytes!("../../../../src/mcp/weight_semantic/fixed_dyadic.rs").as_slice()),
        ("Cargo.toml", include_bytes!("../../Cargo.toml").as_slice()),
        ("Cargo.lock", include_bytes!("../../Cargo.lock").as_slice()),
    ] {
        digest.update((name.len() as u64).to_le_bytes());
        digest.update(name.as_bytes());
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    }
    hex(&digest.finalize())
}

fn execute(input: Input, out: &Path, result: &mut Value, work: &mut Work, deadline: Instant) -> Result<()> {
    ensure!(input.schema == "hepta-original-four-ray-incremental-input-v1", "closed input schema");
    ensure!(input.graphs.len() == 32 && input.rays.len() == 4, "all original32 worlds and four rays");
    let graphs: Vec<OrderedGraph> = input.graphs.into_iter().map(|g| OrderedGraph {
        order: g.order,
        initial: g.initial,
        legal: g.legal,
        terminal: g.terminal_words.into_iter().map(|v| v.map(f64::from_bits)).collect(),
        edges: g.edges.into_iter().map(|row| row.map(|v| v.into_iter().map(|(p, after, fee)|
            OrderedEdge { probability: f64::from_bits(p), after, fee: f64::from_bits(fee) }).collect())).collect(),
    }).collect();
    let mut budget = || -> Result<()> {
        ensure!(Instant::now() < deadline, "whole numerical deadline");
        Ok(())
    };
    let mut comparisons = 0_usize;
    let mut world_updates = 0_usize;
    for (ri, ray) in input.rays.into_iter().enumerate() {
        result["ray_in_progress"] = json!(ri);
        ensure!(ray.index == ri && ray.events.len() == EXPECTED_CELLS[ri], "fixed ray and complete event census");
        ensure!(ray.lo <= ray.hi && ray.hi <= 0x3ff0000000000000, "original finite alpha key domain");
        ensure!(ray.offsets.len() == 33 && ray.offsets[0] == 0 && ray.offsets[32] == TOTAL_STATES
            && ray.offsets.windows(2).all(|x| x[0] < x[1]), "complete original state partition");
        ensure!(ray.parent_masks.len() == TOTAL_STATES && ray.parent_value_words.len() == TOTAL_STATES,
            "complete original parent arrays");
        let mut engines = Vec::new();
        for wi in 0..32 {
            let (lo, hi) = (ray.offsets[wi], ray.offsets[wi + 1]);
            ensure!(graphs[wi].order.len() == hi - lo, "graph/parent state order extent");
            engines.push(IncrementalEngine::new(graphs[wi].clone(), ray.parent_masks[lo..hi].to_vec(),
                ray.parent_value_words[lo..hi].iter().map(|&w| f64::from_bits(w)).collect(), work, &mut budget)?);
        }
        let mut next_key = ray.lo;
        for (ei, event) in ray.events.into_iter().enumerate() {
            result["event_in_progress"] = json!(ei);
            ensure!(event.index == ei && event.lo == next_key && event.lo <= event.hi && event.hi <= ray.hi,
                "unchanged gap-free event order");
            next_key = event.hi.checked_add(1).context("event key overflow")?;
            let mut grouped: BTreeMap<usize, Vec<(usize, u8)>> = BTreeMap::new();
            let mut previous = None;
            for (global, old, new) in event.mask_changes {
                ensure!(global < TOTAL_STATES && previous.is_none_or(|p| p < global), "unique ordered state changes");
                previous = Some(global);
                let wi = ray.offsets.partition_point(|&v| v <= global) - 1;
                let local = global - ray.offsets[wi];
                ensure!(old == engines[wi].allowed()?[local] && new != old
                    && new != 0 && new & !ray.parent_masks[global] == 0, "original masks and parent subset");
                grouped.entry(wi).or_default().push((local, new));
            }
            ensure!(event.world_updates.len() == grouped.len(), "every and only changed world");
            for ((wi, changes), expected) in grouped.into_iter().zip(event.world_updates) {
                ensure!(expected.world == wi, "unchanged original world update order");
                let actual = match engines[wi].apply(&changes, work, &mut budget) {
                    Ok(attempt) => serde_json::to_value(attempt)?,
                    Err(error) => {
                        result["failed_world"] = json!(wi);
                        result["partial_native_attempt"] = serde_json::to_value(engines[wi].last_attempt())?;
                        return Err(error);
                    }
                };
                ensure!(actual["complete"] == true
                    && actual["value_changes"] == serde_json::to_value(&expected.value_changes)?,
                    "every changed value word equals the original record");
                world_updates += 1;
            }
            ensure!(event.initial_words.len() == 32, "complete32 initial words");
            for (wi, expected) in event.initial_words.iter().enumerate() {
                ensure!(word(engines[wi].initial_value()?) == *expected, "original initial value word differs");
                comparisons += 1;
            }
            budget()?;
            result["complete_cells"] = json!(result["complete_cells"].as_u64().unwrap() + 1);
            result["initial_word_comparisons"] = json!(comparisons);
            result["complete_world_updates"] = json!(world_updates);
            if ei % 64 == 0 {
                save(&out.join(format!("PROGRESS_{ri}_{ei:04}.json")),
                    &json!({"completed_prefix":result,"work":work}))?;
            }
        }
        ensure!(next_key == ray.hi + 1, "complete original parent interval");
        let mut final_hash = Sha256::new();
        for engine in &engines {
            for value in engine.values()? { final_hash.update(value.to_le_bytes()); }
        }
        let summary = json!({"ray":ri,"status":"PASS","cells":EXPECTED_CELLS[ri],
            "complete_final_values_sha256":hex(&final_hash.finalize()),"work_cumulative":work});
        save(&out.join(format!("RAY_{ri}.json")), &summary)?;
        result["complete_rays"] = json!(ri + 1);
    }
    ensure!(comparisons == 82528 && work.count("incremental_nodes_recomputed") == 8747
        && work.count("incremental_mask_updates_completed") == 4110
        && work.count("incremental_value_words_changed") == 5195, "original complete work census");
    Ok(())
}

fn main() -> Result<()> {
    let started = Instant::now();
    let args: Vec<_> = std::env::args_os().collect();
    ensure!(args.len() == 3, "input path and create-only output directory");
    let input_path = Path::new(&args[1]);
    let out = Path::new(&args[2]);
    fs::create_dir(out)?;
    let mut result = json!({"schema":"hepta-original-four-ray-native-incremental-probe-v1",
        "status":"FAILED","numeric_source_sha256":source_sha(),"complete_rays":0,"complete_cells":0,
        "new_hidden_or_head_forwards":0,"new_full_baseline_DP":0,"new_optimization":0,
        "new_event_planning":0,"source_authority_from_this_binary":false,
        "new_model_quality_verified":false,"production_adoption":false});
    let deadline = started + Duration::from_secs(30);
    let mut work = Work::new(deadline);
    let computed = (|| -> Result<()> {
        result["mxcsr_before"] = json!(mode()?);
        ensure!(fs::metadata(input_path)?.len() <= 32 * 1024 * 1024, "bounded complete input");
        let raw = fs::read(input_path)?;
        result["input"] = json!({"bytes":raw.len(),"sha256":sha(&raw)});
        let input: Input = serde_json::from_slice(&raw)?;
        execute(input, out, &mut result, &mut work, deadline)?;
        result["mxcsr_after"] = json!(mode()?);
        result["status"] = json!("PASS_ALL_ORIGINAL_EVENTS");
        Ok(())
    })();
    if let Err(error) = &computed { result["error"] = json!(format!("{error:#}")); }
    result["work"] = serde_json::to_value(&work)?;
    result["wall_before_final_write"] = json!(started.elapsed().as_secs_f64());
    save(&out.join("RESULT.json"), &result)?;
    fs::File::open(out)?.sync_all()?;
    println!("{}", json!({"status":result["status"],"cells":result["complete_cells"]}));
    computed
}
