//! Fixed seven-group add-one/leave-one diagnostic: 16 arms, old dev only.
//! No fitting, support search, test selection, parameter tuning or production writes.
#![forbid(unsafe_code)]
mod hcsn_qvi;

use hcsn_qvi::{Model, Output, TraceMode};
use std::error::Error;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

const N: usize = 1495;
const ARMS: usize = 16;
const LABELS: usize = 10;
const TICKS: usize = 80;
const NAMES: [&str; ARMS] = [
    "raw", "anchor", "add_input", "add_cell_bias", "add_gain_logits", "add_links",
    "add_initial", "add_readout", "add_offset", "leave_input", "leave_cell_bias",
    "leave_gain_logits", "leave_links", "leave_initial", "leave_readout", "leave_offset",
];
const GROUP_NAMES: [&str; 7] = ["input", "cell_bias", "gain_logits", "links", "initial", "readout", "offset"];
const GROUPS: [(usize, usize); 7] = [(0,20),(20,28),(28,44),(44,68),(68,76),(76,156),(156,166)];
const MASKS: [u8; ARMS] = [0,127,1,2,4,8,16,32,64,126,125,123,119,111,95,63];
#[derive(Default)]
struct Calls { decoded: usize, encoded: usize, attempted: usize, returned: usize, rows: usize }

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut f = File::options().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?; f.sync_all()?; Ok(())
}
fn json_string(s: &str) -> String {
    let mut out=String::from("\"");
    for c in s.chars() { match c { '\"'=>out.push_str("\\\""), '\\'=>out.push_str("\\\\"), '\n'=>out.push_str("\\n"), '\r'=>out.push_str("\\r"), '\t'=>out.push_str("\\t"), c if c < ' ' => out.push_str(&format!("\\u{:04x}",c as u32)), c=>out.push(c) } }
    out.push('\"'); out
}

fn u32be(data: &[u8], start: usize) -> usize {
    u32::from_be_bytes([data[start],data[start+1],data[start+2],data[start+3]]) as usize
}

fn f32le(data: &[u8], start: usize) -> f64 {
    f32::from_le_bytes([data[start],data[start+1],data[start+2],data[start+3]]) as f64
}

fn argmax(values: &[f64; LABELS]) -> usize {
    let mut best = 0;
    for index in 1..LABELS {
        if values[index] > values[best] {
            best = index;
        }
    }
    best
}

fn same_dynamics(a: &Output, b: &Output) -> bool {
    for index in 0..8 {
        if a.features[index].to_bits() != b.features[index].to_bits()
            || a.event_count[index].to_bits() != b.event_count[index].to_bits()
            || a.state.boundary[index].to_bits() != b.state.boundary[index].to_bits()
            || a.state.escape[index].to_bits() != b.state.escape[index].to_bits()
        {
            return false;
        }
        for bin in 0..40 {
            if a.state.active[index][bin].to_bits() != b.state.active[index][bin].to_bits() {
                return false;
            }
        }
        for bin in 0..8 {
            if a.state.age[index][bin].to_bits() != b.state.age[index][bin].to_bits() {
                return false;
            }
        }
    }
    a.maximum_mass_error.to_bits() == b.maximum_mass_error.to_bits()
        && a.minimum_probability.to_bits() == b.minimum_probability.to_bits()
}

#[derive(Clone)]
struct Stats {
    correct: usize,
    ce: f64,
    brier: f64,
    prediction_counts: [usize; LABELS],
    confusion: [[usize; LABELS]; LABELS],
    max_mass_error: f64,
    minimum_probability: f64,
    event_sum: f64,
    max_logit_error: f64,
    squared_logit_error: f64,
    argmax_disagreements: usize,
    reference_correct: usize,
}

impl Stats {
    fn new() -> Self {
        Self {
            correct: 0,
            ce: 0.0,
            brier: 0.0,
            prediction_counts: [0; LABELS],
            confusion: [[0; LABELS]; LABELS],
            max_mass_error: 0.0,
            minimum_probability: 1.0,
            event_sum: 0.0,
            max_logit_error: 0.0,
            squared_logit_error: 0.0,
            argmax_disagreements: 0,
            reference_correct: 0,
        }
    }
}

fn evaluate(input_root: &Path, output_root: &Path, calls: &mut Calls) -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let raw_bytes = fs::read(input_root.join("trained_raw.hcsnq"))?;
    let anchored_bytes = fs::read(input_root.join("trained_anchored_folded.hcsnq"))?;
    assert_eq!(raw_bytes.len(), 1526);
    assert_eq!(anchored_bytes.len(), 1526);
    assert_eq!(&raw_bytes[..198], &anchored_bytes[..198]);
    let mut models = Vec::with_capacity(ARMS);
    let mut composition = String::from("{\"schema\":\"hcsn.seven-group.byte-composition.v1\",\"header_bytes\":198,\"parameters\":166,\"groups\":[");
    for (g,(start,end)) in GROUPS.iter().copied().enumerate() {
        composition.push_str(&format!("{{\"name\":\"{}\",\"start\":{},\"end_exclusive\":{}}}{}",GROUP_NAMES[g],start,end,if g==6 {""} else {","}));
    }
    composition.push_str("],\"arms\":[");
    for (arm,mask) in MASKS.iter().copied().enumerate() {
        let mut bytes=raw_bytes.clone();
        for (g,(start,end)) in GROUPS.iter().copied().enumerate() {
            if mask & (1 << g) != 0 { bytes[198+8*start..198+8*end].copy_from_slice(&anchored_bytes[198+8*start..198+8*end]); }
        }
        for (g,(start,end)) in GROUPS.iter().copied().enumerate() {
            let origin=if mask & (1 << g) != 0 { &anchored_bytes } else { &raw_bytes };
            assert_eq!(&bytes[198+8*start..198+8*end],&origin[198+8*start..198+8*end]);
        }
        calls.decoded+=1;
        let model=Model::decode(&bytes)?;
        calls.encoded+=1;
        assert_eq!(model.encode(),bytes);
        if arm==0 { assert_eq!(bytes,raw_bytes); }
        if arm==1 { assert_eq!(bytes,anchored_bytes); }
        write_new(&output_root.join(format!("{}.hcsnq",NAMES[arm])),&bytes)?;
        composition.push_str(&format!("{{\"name\":\"{}\",\"anchor_group_mask\":{}}}{}",NAMES[arm],mask,if arm+1==ARMS {""} else {","}));
        models.push(model);
    }
    composition.push_str("]}\n");
    write_new(&output_root.join("MODEL_COMPOSITION.json"),composition.as_bytes())?;
    let data = fs::read(input_root.join("development_inputs.bin"))?;
    assert_eq!(&data[..8], b"HCSNI01\0");
    assert_eq!((u32be(&data, 8), u32be(&data, 12), u32be(&data, 16)), (N, 8, 10));
    assert_eq!(data.len(), 20 + N * 8 * 5 * 4 + N);
    let labels = &data[20 + N * 8 * 5 * 4..];
    assert!(labels.iter().all(|value| usize::from(*value) < LABELS));
    let references = [
        fs::read(input_root.join("trained_raw.torch_logits.bin"))?,
        fs::read(input_root.join("trained_anchored_folded.torch_logits.bin"))?,
    ];
    for reference in &references {
        assert_eq!(&reference[..8], b"HCSNP01\0");
        assert_eq!((u32be(reference, 8), u32be(reference, 12)), (N, LABELS));
        assert_eq!(reference.len(), 16 + N * LABELS * 4);
    }
    let previous=fs::read(input_root.join("PRIOR_FOUR_ARM_FEATURES_LOGITS.private.bin"))?;
    assert_eq!(&previous[..8],b"HCSNC01\0");
    assert_eq!((u32be(&previous,8),u32be(&previous,12),u32be(&previous,16),u32be(&previous,20)),(N,4,8,LABELS));
    assert_eq!(previous.len(),24+N+N*4*18*8);
    assert_eq!(&previous[24..24+N],labels);
    let mut prior_reference_words_checked=0_usize;
    let mut prior_reference_word_mismatches=0_usize;
    let mut saved = BufWriter::new(File::options().write(true).create_new(true).open(output_root.join("ALL_GROUP_FEATURES_LOGITS.private.bin"))?);
    saved.write_all(b"HCSNG01\0")?;
    for value in [N, ARMS, 8, LABELS] {
        saved.write_all(&(value as u32).to_be_bytes())?;
    }
    saved.write_all(labels)?;
    let mut stats = vec![Stats::new(); ARMS];
    let mut pair_wins = [[0_usize; ARMS]; ARMS];
    let mut pair_changes = [[0_usize; ARMS]; ARMS];
    let mut dynamics_same_rows = [0_usize; 4];
    let mut label_counts = [0_usize; LABELS];
    for (sample, label_byte) in labels.iter().copied().enumerate() {
        let label = usize::from(label_byte);
        label_counts[label] += 1;
        let inputs: Vec<[f64; 5]> = (0..TICKS)
            .map(|tick| std::array::from_fn(|column| f32le(&data, 20 + ((sample * 8 + tick / 10) * 5 + column) * 4)))
            .collect();
        let mut actuals = Vec::with_capacity(ARMS);
        let mut predictions = [0_usize; ARMS];
        for (arm, model) in models.iter().enumerate() {
            calls.attempted+=1;
            let actual = model.forward(&inputs, TraceMode::Omit)?;
            calls.returned+=1;
            assert!(actual.logits.iter().chain(actual.features.iter()).all(|value| value.is_finite()));
            let prediction = argmax(&actual.logits);
            predictions[arm] = prediction;
            let item = &mut stats[arm];
            item.correct += usize::from(prediction == label);
            item.prediction_counts[prediction] += 1;
            item.confusion[label][prediction] += 1;
            let maximum = actual.logits[prediction];
            let exp: [f64; LABELS] = actual.logits.map(|value| (value - maximum).exp());
            let normalizer: f64 = exp.iter().sum();
            item.ce += maximum - actual.logits[label] + normalizer.ln();
            for (class, value) in exp.iter().enumerate() {
                let residual = value / normalizer - if class == label { 1.0 } else { 0.0 };
                item.brier += residual * residual;
            }
            item.max_mass_error = item.max_mass_error.max(actual.maximum_mass_error);
            item.minimum_probability = item.minimum_probability.min(actual.minimum_probability);
            item.event_sum += actual.event_count.iter().sum::<f64>();
            if arm == 0 || arm == 1 {
                let reference = &references[arm];
                let old_arm=if arm==0 {0} else {3};
                for (coordinate,value) in actual.features.iter().chain(actual.logits.iter()).enumerate() {
                    let pos=24+N+((sample*4+old_arm)*18+coordinate)*8;
                    let expected=u64::from_le_bytes([previous[pos],previous[pos+1],previous[pos+2],previous[pos+3],previous[pos+4],previous[pos+5],previous[pos+6],previous[pos+7]]);
                    prior_reference_words_checked+=1;
                    prior_reference_word_mismatches+=usize::from(value.to_bits()!=expected);
                }
                let expected: [f64; LABELS] = std::array::from_fn(|column| f32le(reference, 16 + (sample * LABELS + column) * 4));
                assert!(expected.iter().all(|value| value.is_finite()));
                let reference_prediction = argmax(&expected);
                item.argmax_disagreements += usize::from(prediction != reference_prediction);
                item.reference_correct += usize::from(reference_prediction == label);
                for (actual_logit, reference_logit) in actual.logits.iter().zip(expected) {
                    let error = actual_logit - reference_logit;
                    item.max_logit_error = item.max_logit_error.max(error.abs());
                    item.squared_logit_error += error * error;
                }
            }
            for value in actual.features.iter().chain(actual.logits.iter()) {
                saved.write_all(&value.to_le_bytes())?;
            }
            actuals.push(actual);
        }
        dynamics_same_rows[0] += usize::from(same_dynamics(&actuals[0], &actuals[7]));
        dynamics_same_rows[1] += usize::from(same_dynamics(&actuals[0], &actuals[8]));
        dynamics_same_rows[2] += usize::from(same_dynamics(&actuals[1], &actuals[14]));
        dynamics_same_rows[3] += usize::from(same_dynamics(&actuals[1], &actuals[15]));
        calls.rows+=1;
        for first in 0..ARMS {
            for second in 0..ARMS {
                pair_wins[first][second] += usize::from(predictions[first] == label && predictions[second] != label);
                pair_changes[first][second] += usize::from(predictions[first] != predictions[second]);
            }
        }
        if matches!(sample + 1, 100 | 500 | 1000 | N) {
            println!("progress_rows={}", sample + 1);
        }
    }
    saved.flush()?;
    let mut qualified = dynamics_same_rows == [N, N, N, N]
        && prior_reference_words_checked==N*2*18 && prior_reference_word_mismatches==0
        && calls.attempted==N*ARMS && calls.returned==N*ARMS && calls.rows==N;
    for (arm, max_tolerance, rms_tolerance, correct) in [(0, 3e-5, 4e-6, 1135), (1, 2e-4, 3e-5, 1357)] {
        let item = &stats[arm];
        qualified &= item.max_logit_error <= max_tolerance
            && (item.squared_logit_error / (N * LABELS) as f64).sqrt() <= rms_tolerance
            && item.argmax_disagreements == 0
            && item.correct == correct
            && item.reference_correct == correct;
    }
    qualified &= stats.iter().all(|item| item.max_mass_error < 1e-11 && item.minimum_probability >= -2e-14);
    if stats.iter().any(|x| !x.ce.is_finite() || !x.brier.is_finite() || !x.event_sum.is_finite() || !x.max_mass_error.is_finite() || !x.minimum_probability.is_finite() || !x.max_logit_error.is_finite() || !x.squared_logit_error.is_finite()) {
        return Err("nonfinite aggregate; original full binary output retained".into());
    }
    let mut report = BufWriter::new(File::options().write(true).create_new(true).open(output_root.join("RESULT.json"))?);
    writeln!(report, "{{\"schema\":\"hcsn.seven-group.attribution.v1\",\"qualified\":{qualified},\"samples\":{N},\"arms\":{ARMS},\"forward_calls\":{},\"law_steps\":{},\"training_steps\":0,\"new_holdout\":false,\"label_counts\":{label_counts:?},\"same_dynamics_rows\":{dynamics_same_rows:?},\"pair_wins\":{pair_wins:?},\"pair_prediction_changes\":{pair_changes:?},\"results\":[", N * ARMS, N * ARMS * TICKS)?;
    for (arm, item) in stats.iter().enumerate() {
        let separator = if arm + 1 == ARMS { "" } else { "," };
        let present = label_counts.iter().filter(|count| **count > 0).count();
        let macro_recall = (0..LABELS).filter(|class| label_counts[*class] > 0).map(|class| item.confusion[class][class] as f64 / label_counts[class] as f64).sum::<f64>() / present as f64;
        let reference_evaluated = arm == 0 || arm == 1;
        writeln!(report, "{{\"name\":\"{}\",\"correct\":{},\"cross_entropy\":{},\"brier_sum\":{},\"macro_recall_present_classes\":{macro_recall},\"reference_evaluated\":{reference_evaluated},\"prediction_counts\":{:?},\"confusion\":{:?},\"max_mass_error\":{},\"minimum_probability\":{},\"total_expected_events\":{},\"max_f32_reference_error\":{},\"rms_f32_reference_error\":{},\"reference_argmax_disagreements\":{},\"reference_correct\":{}}}{separator}", NAMES[arm], item.correct, item.ce / N as f64, item.brier / N as f64, item.prediction_counts, item.confusion, item.max_mass_error, item.minimum_probability, item.event_sum, item.max_logit_error, (item.squared_logit_error / (N * LABELS) as f64).sqrt(), item.argmax_disagreements, item.reference_correct)?;
    }
    writeln!(report, "],\"group_endpoint_contrasts\":[")?;
    for g in 0..7 {
        let add=stats[2+g].correct as i64-stats[0].correct as i64;
        let leave=stats[1].correct as i64-stats[9+g].correct as i64;
        let add_ce=(stats[0].ce-stats[2+g].ce)/N as f64;
        let leave_ce=(stats[9+g].ce-stats[1].ce)/N as f64;
        writeln!(report,"{{\"group\":\"{}\",\"add_one_delta_correct\":{},\"leave_one_cost_correct\":{},\"context_gap_correct\":{},\"add_one_ce_reduction\":{},\"leave_one_ce_increase\":{},\"context_gap_ce\":{}}}{}",GROUP_NAMES[g],add,leave,leave-add,add_ce,leave_ce,leave_ce-add_ce,if g==6 {""} else {","})?;
    }
    writeln!(report, "],\"prior_reference_words_checked\":{},\"prior_reference_word_mismatches\":{},\"model_decode_calls\":{},\"model_encode_calls\":{},\"same_dynamics_pair_rows_expected\":{},\"quality_admission\":false,\"main_wall_seconds\":{}}}",prior_reference_words_checked,prior_reference_word_mismatches,calls.decoded,calls.encoded,N*4,started.elapsed().as_secs_f64())?;
    report.flush()?;
    println!("qualified={qualified}");
    if !qualified {
        return Err("original parity or dynamics qualification failed; evidence retained".into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len()!=3 {return Err("expected input and fresh output directories".into());}
    let output=Path::new(&args[2]);fs::create_dir(output)?;
    let mut calls=Calls::default();let start=Instant::now();
    let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||evaluate(Path::new(&args[1]),output,&mut calls)));
    let failure=match outcome {Ok(Ok(()))=>None,Ok(Err(e))=>Some(e.to_string()),Err(_)=>Some("panic; retained original prefix, no retry".to_owned())};
    let terminal=format!("{{\"status\":\"{}\",\"error\":{},\"decode_attempts\":{},\"encode_calls\":{},\"forward_attempted\":{},\"forward_returned\":{},\"fully_completed_rows\":{},\"law_steps_completed_forward_lower_bound\":{},\"law_steps_attempted_forward_upper_bound\":{},\"partial_forward_step_count_observed\":false,\"training_steps\":0,\"RNG_calls\":0,\"official_test_reads\":0,\"wall_seconds\":{}}}\n",if failure.is_none(){"COMPLETE"}else{"FAILED"},failure.as_ref().map_or("null".to_owned(),|x|json_string(x)),calls.decoded,calls.encoded,calls.attempted,calls.returned,calls.rows,calls.returned*TICKS,calls.attempted*TICKS,start.elapsed().as_secs_f64());
    write_new(&output.join("WORKER_TERMINAL.json"),terminal.as_bytes())?;
    if let Some(message)=failure {return Err(message.into());}Ok(())
}
