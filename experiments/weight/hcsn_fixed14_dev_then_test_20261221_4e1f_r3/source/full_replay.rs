//! Prepared-only full HCSN artifact replay: all dev gates before any test open.
#![forbid(unsafe_code)]
mod hcsn_qvi;
mod replay_checks;
mod replay_io;

use hcsn_qvi::{Model, Output, TraceMode};
use replay_checks::{same_dynamics, same_state, saved_feature_head, Counts, Journal, Stats};
use replay_io::{bounded_read, create_bytes, json_string, need, Dataset, DevReference, Result, BASE_NAMES, DEV_N, OPTIONAL_NAME, TEST_N};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

struct Loaded { names: Vec<String>, models: Vec<Model> }

fn load_models(root: &Path, output: &Path, counts: &mut Counts) -> Result<Loaded> {
    let roster = bounded_read(&root.join("inputs/ARMS_FROZEN.tsv"), 2048)?;
    let text = std::str::from_utf8(&roster)?;
    need(text.ends_with('\n'), "frozen roster ends in newline")?;
    let lines: Vec<&str> = text.lines().collect();
    need(lines.len() == 13 || lines.len() == 14, "fixed thirteen or prequalified fourteen arms")?;
    let roundtrip = output.join("decoded_roundtrips");
    fs::create_dir(&roundtrip)?;
    let mut names = Vec::new();
    let mut models = Vec::new();
    let mut raw = Vec::new();
    for (arm, line) in lines.iter().enumerate() {
        let name = if arm < 13 { BASE_NAMES[arm] } else { OPTIONAL_NAME };
        need(*line == format!("{name}\t{name}.hcsnq"), "exact preregistered model order and basename")?;
        let bytes = bounded_read(&root.join("inputs/models").join(format!("{name}.hcsnq")), 1526)?;
        need(bytes.len() == 1526, "complete model file size")?;
        if arm == 0 { raw = bytes.clone(); }
        need(bytes[..198] == raw[..198], "original complete model schema header")?;
        if arm != 2 { need(bytes[..806] == raw[..806], "raw dynamics prefix including all 76 original words")?; }
        let model = Model::decode(&bytes)?;
        counts.decoded_models += 1;
        let encoded = model.encode();
        need(encoded == bytes, "actual artifact decode/encode complete byte equality")?;
        counts.exact_encoded_models += 1;
        create_bytes(&roundtrip.join(format!("{name}.hcsnq")), &encoded)?;
        names.push(name.to_string());
        models.push(model);
    }
    let original_state = models[0].initial_state()?;
    counts.explicit_initial_state_calls += 1;
    for (arm, model) in models.iter().enumerate().skip(1) {
        let initial = model.initial_state()?;
        counts.explicit_initial_state_calls += 1;
        if arm != 2 { same_state(&original_state, &initial, &mut counts.initial_state_words_compared)?; }
    }
    need(counts.initial_state_words_compared == ((models.len() - 2) * 400) as u64, "initial state word count")?;
    Ok(Loaded { names, models })
}

fn phase(root: &Path, name: &str, phase_id: u64, data: &Dataset, loaded: &Loaded,
         reference: Option<&DevReference>, counts: &mut Counts, journal: &mut Journal) -> Result<()> {
    let arms = loaded.models.len();
    let mut saved = replay_io::saved_record_writer(&root.join(format!("{name}_FEATURES_LOGITS.private.bin")), &data.labels, arms)?;
    let mut stats = vec![Stats::new(); arms];
    let mut wins = vec![vec![0_usize; arms]; arms];
    let mut changes = vec![vec![0_usize; arms]; arms];
    let mut rows_complete = 0;
    let mut current_row = 0;
    let mut current_arm = 0;
    let started = Instant::now();
    let outcome: Result<()> = (|| {
        for row in 0..data.labels.len() {
            current_row = row;
            let inputs = data.repeated_f64(row);
            let label = usize::from(data.labels[row]);
            let mut raw: Option<Output> = None;
            let mut predictions = vec![0_usize; arms];
            for (arm, model) in loaded.models.iter().enumerate() {
                current_arm = arm;
                journal.event(1, phase_id, row, arm)?;
                if phase_id == 1 { counts.dev_forward_started += 1; } else { counts.test_forward_started += 1; }
                let actual = model.forward(&inputs, TraceMode::Retain)?;
                if phase_id == 1 { counts.dev_forward_completed += 1; } else { counts.test_forward_completed += 1; }
                journal.event(2, phase_id, row, arm)?;
                need(actual.trace.len() == 80, "all original model steps retained")?;
                // Preserve actual output before a comparison can reject it.
                for value in actual.features.iter().chain(actual.logits.iter()) { saved.write_all(&value.to_le_bytes())?; }
                predictions[arm] = stats[arm].add(&actual, label)?;
                counts.metric_softmax_rows += 1;
                if let Some(expected) = reference {
                    let features = expected.features(row, arm == 2)?;
                    for j in 0..8 {
                        counts.saved_feature_words_compared += 1;
                        need(actual.features[j].to_bits() == features[j].to_bits(), "saved original development feature word")?;
                    }
                    let logits = if arm < 13 { expected.logits(row, arm)? } else {
                        counts.optional_q23_cached_feature_head_rows += 1;
                        saved_feature_head(model, &features)
                    };
                    stats[arm].compare(&actual, &logits, model, counts)?;
                }
                if arm != 0 && arm != 2 { same_dynamics(raw.as_ref().ok_or("raw output must be first")?, &actual, counts)?; }
                if arm == 0 { raw = Some(actual); }
            }
            for a in 0..arms { for b in 0..arms {
                wins[a][b] += usize::from(predictions[a] == label && predictions[b] != label);
                changes[a][b] += usize::from(predictions[a] != predictions[b]);
            } }
            rows_complete += 1;
            if phase_id == 1 { counts.dev_rows_complete += 1; } else { counts.test_rows_complete += 1; }
            journal.event(3, phase_id, row, 0)?;
        }
        Ok(())
    })();
    let original_error = outcome.as_ref().err().map(|e| e.to_string());
    // Even a failed development comparison closes and preserves all output
    // already written; no test read follows that failure.
    let flush = saved.flush().and_then(|_| saved.get_ref().sync_all());
    let flush_error = flush.as_ref().err().map(|e| e.to_string());
    let passed = outcome.is_ok() && flush.is_ok();
    let results: Vec<String> = stats.iter().zip(&loaded.names).map(|(s, n)| s.json(n)).collect();
    let report = format!(concat!("{{\"schema\":\"hcsn.full.artifact.replay.phase.v1\",\"phase\":{},",
        "\"passed\":{},\"expected_rows\":{},\"complete_rows\":{},\"arms\":{},",
        "\"current_row\":{},\"current_arm\":{},\"error\":{},\"flush_error\":{},",
        "\"reference_kind\":{},\"pair_correct_only_wins\":{:?},\"pair_prediction_changes\":{:?},",
        "\"results\":[{}],\"cumulative_counts\":{},\"phase_wall_seconds\":{},",
        "\"statistical_unit\":\"input row; repeated steps, arms, and words are not independent samples\",",
        "\"confidence_intervals\":null,\"p_values\":null,\"production_authority\":false}}\n"),
        json_string(name), passed, data.labels.len(), rows_complete, arms, current_row, current_arm,
        original_error.as_ref().map(|e| json_string(e)).unwrap_or_else(|| "null".into()),
        flush_error.as_ref().map(|e| json_string(e)).unwrap_or_else(|| "null".into()),
        if phase_id == 1 { "\"13 frozen saved outputs; optional Q23 actual artifact head on saved raw features\"" } else { "null" },
        wins, changes, results.join(","), counts.json(), started.elapsed().as_secs_f64());
    create_bytes(&root.join(format!("{name}_RESULT.json")), report.as_bytes())?;
    journal.sync()?;
    if let Some(error) = original_error { return Err(error.into()); }
    flush?;
    need(rows_complete == data.labels.len(), "complete phase row count")?;
    Ok(())
}

fn run(input: &Path, official_test: &Path, output: &Path, counts: &mut Counts, journal: &mut Journal) -> Result<()> {
    // No test path stat/read occurs in this function before the explicit grant.
    let (development, position) = replay_io::original_dev(
        &input.join("inherited/development_inputs.bin"), &input.join("inputs/DEV_RAW_ROWS.private.bin"))?;
    create_bytes(&output.join("DEV_CODEC_PASSED.json"), b"{\"passed\":true,\"F32_words\":59800,\"labels\":1495,\"whole_encoded_file_equal\":true,\"official_test_opened\":false}\n")?;
    let loaded = load_models(input, output, counts)?;
    let reference = DevReference::read(&input.join("inherited/ALL_FEATURES_LOGITS.private.bin"),
                                     &input.join("inputs/DEV_REFERENCE_LOGITS13.private.bin"), &development.labels)?;
    phase(output, "DEV", 1, &development, &loaded, Some(&reference), counts, journal)?;
    let arms = loaded.models.len();
    need(counts.dev_forward_completed == DEV_N * arms && counts.dev_rows_complete == DEV_N,
         "all frozen development arms before test eligibility")?;
    counts.dev_gate_passed = true;
    let gate = format!("{{\"schema\":\"hcsn.dev.before.test.gate.v1\",\"passed\":true,\"arms\":{},\"development_rows\":1495,\"result\":\"DEV_RESULT.json\",\"official_test_opened\":false,\"awaiting_owner_hash_grant\":true,\"counts\":{}}}\n", arms, counts.json());
    replay_io::publish_gate(&output.join("DEV_GATE_PASSED.json"), gate.as_bytes())?;
    journal.event(4, 1, DEV_N, 0)?;
    journal.sync()?;
    println!("development_gate_passed; waiting for owner to pin the sealed official test bytes");
    std::io::stdout().flush()?;
    // The bounded owner first validates the complete dev result, then hashes
    // the opaque official test against the pre-frozen commitment. No grant on
    // any discrepancy. EOF or absent parent is a failure, never a fallback.
    let mut grant = [0_u8; 18];
    std::io::stdin().read_exact(&mut grant)?;
    need(&grant == b"TEST_BYTES_PINNED\n", "one exact owner test grant")?;
    counts.owner_test_grant_received = true;
    journal.event(5, 2, 0, 0)?;
    counts.test_file_open_attempted = true;
    let test = replay_io::parse_official_test(official_test, &position)?;
    counts.test_parse_complete = true;
    journal.event(6, 2, TEST_N, 0)?;
    create_bytes(&output.join("TEST_INPUTS.private.bin"), &test.encoded())?;
    phase(output, "TEST", 2, &test, &loaded, None, counts, journal)?;
    let rows = DEV_N + TEST_N;
    need(counts.test_rows_complete == TEST_N && counts.test_forward_completed == TEST_N * arms,
         "complete frozen official test roster")?;
    need(counts.raw_dynamics_comparisons == rows * (arms - 2)
         && counts.raw_dynamics_words_compared == (rows * (arms - 2)) as u64 * 36_258,
         "all raw-body steps/states/features/events word checks")?;
    need(counts.saved_feature_words_compared == DEV_N * arms * 8
         && counts.reference_logit_words_compared == DEV_N * arms * 10
         && counts.optional_q23_cached_feature_head_rows == (if arms == 14 { DEV_N } else { 0 })
         && counts.metric_softmax_rows == rows * arms,
         "complete saved-reference/metric accounting")?;
    journal.sync()?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    need(args.len() == 4, "input root, sealed official test path, fresh output directory")?;
    let input = Path::new(&args[1]);
    let official_test = Path::new(&args[2]);
    let output = Path::new(&args[3]);
    fs::create_dir(output)?;
    let started = Instant::now();
    let mut counts = Counts::default();
    let mut journal = Journal::new(&output.join("CALL_JOURNAL.private.bin"))?;
    let outcome = run(input, official_test, output, &mut counts, &mut journal);
    let report = format!(concat!("{{\"schema\":\"hcsn.full.artifact.replay.result.v1\",\"status\":{},",
        "\"passed\":{},\"error\":{},\"counts\":{},\"main_wall_seconds\":{},",
        "\"development_role\":\"previously used development; mandatory compatibility gate\",",
        "\"official_test_role\":\"pre-frozen complete roster; once observed, no longer untouched\",",
        "\"Q23_role\":\"optional only if qualified and frozen before this event; fixed all-fit OLS, never selected by test\",",
        "\"full_state_trace_storage\":\"retained transiently for complete bit comparisons; output stores all features/logits and exact comparison counts, not all trace bytes\",",
        "\"interruption_counting\":\"forward_started records a committed call intent; before completion it is an upper bound on calls actually entered\",",
        "\"production_authority\":false}}\n"),
        json_string(if outcome.is_ok() { "COMPLETE" } else { "FAILED" }), outcome.is_ok(),
        outcome.as_ref().err().map(|e| json_string(&e.to_string())).unwrap_or_else(|| "null".into()),
        counts.json(), started.elapsed().as_secs_f64());
    create_bytes(&output.join("RESULT.json"), report.as_bytes())?;
    journal.sync()?;
    println!("{}", report.trim_end());
    outcome
}
