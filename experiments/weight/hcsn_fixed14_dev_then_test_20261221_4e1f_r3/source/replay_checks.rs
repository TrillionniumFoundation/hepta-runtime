//! Frozen comparisons and descriptive metrics. No fitting or model selection.
use crate::hcsn_qvi::{Model, Output, State};
use crate::replay_io::{need, Result, TICKS};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

pub fn argmax(x: &[f64; 10]) -> usize {
    let mut k = 0;
    for i in 1..10 { if x[i] > x[k] { k = i; } }
    k
}
fn json_number(x: f64) -> String {
    if x.is_finite() { x.to_string() } else { "null".into() }
}

pub struct Journal { file: File, sequence: u64 }
impl Journal {
    pub fn new(path: &Path) -> Result<Self> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(b"HCSNJ01\0")?;
        file.write_all(&24_u32.to_be_bytes())?;
        file.write_all(&0_u32.to_be_bytes())?;
        file.sync_all()?;
        Ok(Self { file, sequence: 0 })
    }
    /// Each record is LE u64: monotonic sequence, kind, phase<<48|row<<16|arm.
    /// 1=forward intent, 2=forward returned successfully, 3=row fully checked,
    /// 4=dev gate persisted, 5=test grant received, 6=test parse succeeded.
    pub fn event(&mut self, kind: u64, phase: u64, row: usize, arm: usize) -> Result<()> {
        need(phase <= 2 && row < (1 << 32) && arm < (1 << 16), "journal index range")?;
        self.sequence += 1;
        let mut record = [0_u8; 24];
        for (j, value) in [self.sequence, kind, (phase << 48) | ((row as u64) << 16) | arm as u64].iter().enumerate() {
            record[j * 8..j * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        // File is deliberately unbuffered: partial/crashed events keep the last
        // OS-visible call intent. This is not a per-call storage fsync promise.
        self.file.write_all(&record)?;
        Ok(())
    }
    pub fn sync(&mut self) -> Result<()> { self.file.sync_all()?; Ok(()) }
}

#[derive(Default)]
pub struct Counts {
    pub decoded_models: usize,
    pub exact_encoded_models: usize,
    pub explicit_initial_state_calls: usize,
    pub initial_state_words_compared: u64,
    pub dev_forward_started: usize,
    pub dev_forward_completed: usize,
    pub test_forward_started: usize,
    pub test_forward_completed: usize,
    pub dev_rows_complete: usize,
    pub test_rows_complete: usize,
    pub raw_dynamics_comparisons: usize,
    pub raw_dynamics_words_compared: u64,
    pub saved_feature_words_compared: usize,
    pub reference_logit_words_compared: usize,
    pub optional_q23_cached_feature_head_rows: usize,
    pub metric_softmax_rows: usize,
    pub test_file_open_attempted: bool,
    pub test_parse_complete: bool,
    pub dev_gate_passed: bool,
    pub owner_test_grant_received: bool,
}
impl Counts {
    pub fn json(&self) -> String {
        let completed = self.dev_forward_completed + self.test_forward_completed;
        let started = self.dev_forward_started + self.test_forward_started;
        format!(concat!("{{\"decoded_models\":{},\"exact_encoded_models\":{},",
            "\"explicit_initial_state_calls\":{},\"initial_state_words_compared\":{},",
            "\"dev_forward_started\":{},\"dev_forward_completed\":{},",
            "\"test_forward_started\":{},\"test_forward_completed\":{},",
            "\"dev_rows_complete\":{},\"test_rows_complete\":{},",
            "\"raw_dynamics_comparisons\":{},\"raw_dynamics_words_compared\":{},",
            "\"saved_feature_words_compared\":{},\"reference_logit_words_compared\":{},",
            "\"optional_q23_cached_feature_head_rows\":{},\"metric_softmax_rows\":{},",
            "\"full_forward_started\":{},\"full_forward_completed\":{},",
            "\"completed_forward_law_steps\":{},\"law_steps_upper_bound\":{},",
            "\"implicit_initial_state_calls_in_forward_upper_bound\":{},",
            "\"test_file_open_attempted\":{},\"test_parse_complete\":{},",
            "\"dev_gate_passed\":{},\"owner_test_grant_received\":{},",
            "\"fitting\":0,\"RNG\":0,\"parameter_edits\":0,\"candidate_selection\":0}}"),
            self.decoded_models, self.exact_encoded_models,
            self.explicit_initial_state_calls, self.initial_state_words_compared,
            self.dev_forward_started, self.dev_forward_completed,
            self.test_forward_started, self.test_forward_completed,
            self.dev_rows_complete, self.test_rows_complete,
            self.raw_dynamics_comparisons, self.raw_dynamics_words_compared,
            self.saved_feature_words_compared, self.reference_logit_words_compared,
            self.optional_q23_cached_feature_head_rows, self.metric_softmax_rows,
            started, completed, completed * TICKS, started * TICKS, started,
            self.test_file_open_attempted, self.test_parse_complete,
            self.dev_gate_passed, self.owner_test_grant_received)
    }
}

fn word(a: f64, b: f64, count: &mut u64) -> Result<()> {
    *count += 1;
    need(a.is_finite() && b.is_finite() && a.to_bits() == b.to_bits(), "finite bit-identical dynamics word")
}
pub fn same_state(a: &State, b: &State, count: &mut u64) -> Result<()> {
    for i in 0..8 {
        word(a.boundary[i], b.boundary[i], count)?;
        word(a.escape[i], b.escape[i], count)?;
        for j in 0..40 { word(a.active[i][j], b.active[i][j], count)?; }
        for j in 0..8 { word(a.age[i][j], b.age[i][j], count)?; }
    }
    Ok(())
}
pub fn same_dynamics(a: &Output, b: &Output, counts: &mut Counts) -> Result<()> {
    need(a.trace.len() == TICKS && b.trace.len() == TICKS, "complete retained 80-step traces")?;
    let before = counts.raw_dynamics_words_compared;
    let count = &mut counts.raw_dynamics_words_compared;
    for (x, y) in a.trace.iter().zip(&b.trace) {
        same_state(&x.state, &y.state, count)?;
        for i in 0..8 {
            for j in 0..2 { word(x.observations[i][j], y.observations[i][j], count)?; }
            word(x.drive[i], y.drive[i], count)?;
            word(x.target[i], y.target[i], count)?;
            word(x.velocity[i], y.velocity[i], count)?;
            word(x.events[i], y.events[i], count)?;
        }
    }
    same_state(&a.state, &b.state, count)?;
    for i in 0..8 {
        word(a.features[i], b.features[i], count)?;
        word(a.event_count[i], b.event_count[i], count)?;
    }
    word(a.maximum_mass_error, b.maximum_mass_error, count)?;
    word(a.minimum_probability, b.minimum_probability, count)?;
    need(*count - before == 36_258, "full dynamics comparison word accounting")?;
    counts.raw_dynamics_comparisons += 1;
    Ok(())
}

/// Optional Q23 development reference uses the ACTUAL quantized artifact's
/// decoded head and saved original raw features. It is not the float OLS head.
pub fn saved_feature_head(model: &Model, features: &[f64; 8]) -> [f64; 10] {
    let p = model.parameters();
    std::array::from_fn(|out| {
        let mut value = p[156 + out];
        for feature in 0..8 { value += features[feature] * p[76 + feature * 10 + out]; }
        value
    })
}
pub fn reference_bound(model: &Model, features: &[f64; 8], out: usize) -> Result<f64> {
    let p = model.parameters();
    let mut scale = 1.0 + p[156 + out].abs();
    for feature in 0..8 { scale += features[feature].abs() * p[76 + feature * 10 + out].abs(); }
    let bound = 64.0 * f64::EPSILON * scale;
    need(bound.is_finite() && bound > 0.0, "finite positive saved-logit tolerance")?;
    Ok(bound)
}

#[derive(Clone)]
pub struct Stats {
    pub rows: usize,
    pub correct: usize,
    ce: f64,
    brier: f64,
    predictions: [usize; 10],
    confusion: [[usize; 10]; 10],
    ties: usize,
    mass: f64,
    minimum: f64,
    events: f64,
    pub reference_rows: usize,
    pub reference_argmax_disagreements: usize,
    pub maximum_reference_error: f64,
    pub maximum_reference_error_over_bound: f64,
}
impl Stats {
    pub fn new() -> Self {
        Self { rows: 0, correct: 0, ce: 0.0, brier: 0.0, predictions: [0; 10], confusion: [[0; 10]; 10],
            ties: 0, mass: 0.0, minimum: 1.0, events: 0.0, reference_rows: 0,
            reference_argmax_disagreements: 0, maximum_reference_error: 0.0, maximum_reference_error_over_bound: 0.0 }
    }
    pub fn add(&mut self, out: &Output, label: usize) -> Result<usize> {
        need(label < 10 && out.features.iter().chain(out.logits.iter()).chain(out.event_count.iter()).all(|x| x.is_finite()), "finite original full output")?;
        need(out.maximum_mass_error.is_finite() && out.maximum_mass_error < 1e-11
             && out.minimum_probability.is_finite() && out.minimum_probability >= -2e-14, "inherited mass/probability gate")?;
        let prediction = argmax(&out.logits);
        let maximum = out.logits[prediction];
        let exponent = out.logits.map(|x| (x - maximum).exp());
        let normalizer: f64 = exponent.iter().sum();
        let ce = maximum - out.logits[label] + normalizer.ln();
        let brier: f64 = exponent.iter().enumerate().map(|(i, p)| {
            let error = p / normalizer - if i == label { 1.0 } else { 0.0 }; error * error
        }).sum();
        need(ce.is_finite() && brier.is_finite(), "finite stable metric")?;
        self.rows += 1;
        self.correct += usize::from(prediction == label);
        self.ce += ce;
        self.brier += brier;
        self.predictions[prediction] += 1;
        self.confusion[label][prediction] += 1;
        self.ties += usize::from(out.logits.iter().filter(|x| **x == maximum).count() > 1);
        self.mass = self.mass.max(out.maximum_mass_error);
        self.minimum = self.minimum.min(out.minimum_probability);
        self.events += out.event_count.iter().sum::<f64>();
        need(self.ce.is_finite() && self.brier.is_finite() && self.events.is_finite(), "finite accumulated metrics")?;
        Ok(prediction)
    }
    pub fn compare(&mut self, actual: &Output, expected: &[f64; 10], model: &Model, counts: &mut Counts) -> Result<()> {
        need(expected.iter().all(|x| x.is_finite()), "finite reference logits")?;
        self.reference_rows += 1;
        self.reference_argmax_disagreements += usize::from(argmax(&actual.logits) != argmax(expected));
        for j in 0..10 {
            let error = (actual.logits[j] - expected[j]).abs();
            let bound = reference_bound(model, &actual.features, j)?;
            self.maximum_reference_error = self.maximum_reference_error.max(error);
            self.maximum_reference_error_over_bound = self.maximum_reference_error_over_bound.max(error / bound);
            counts.reference_logit_words_compared += 1;
            need(error.is_finite() && error <= bound, "saved-logit 64-epsilon numerical gate")?;
        }
        need(self.reference_argmax_disagreements == 0, "exact first-index dev prediction gate")
    }
    pub fn json(&self, name: &str) -> String {
        let mean = |x: f64| if self.rows == 0 { "null".into() } else { json_number(x / self.rows as f64) };
        let class_counts: [usize; 10] = std::array::from_fn(|i| self.confusion[i].iter().sum());
        let present = class_counts.iter().filter(|x| **x > 0).count();
        let recall = if present == 0 { "null".into() } else {
            json_number((0..10).filter(|i| class_counts[*i] > 0).map(|i| self.confusion[i][i] as f64 / class_counts[i] as f64).sum::<f64>() / present as f64)
        };
        let diagnostic_nulls_present = [self.ce, self.brier, self.mass, self.minimum, self.events,
            self.maximum_reference_error, self.maximum_reference_error_over_bound].iter().any(|x| !x.is_finite());
        format!(concat!("{{\"name\":{},\"rows\":{},\"correct\":{},\"accuracy\":{},\"cross_entropy\":{},",
            "\"brier_sum_over_classes_mean_rows\":{},\"macro_recall_present_classes\":{},",
            "\"label_counts\":{:?},\"prediction_counts\":{:?},\"confusion\":{:?},",
            "\"first_index_tie_rows\":{},\"maximum_mass_error\":{},\"minimum_probability\":{},",
            "\"total_expected_events\":{},\"reference_evaluated_rows\":{},",
            "\"reference_argmax_disagreements\":{},\"maximum_reference_error\":{},",
            "\"maximum_reference_error_over_bound\":{},\"nonfinite_diagnostics_serialized_as_null\":{}}}"),
            crate::replay_io::json_string(name), self.rows, self.correct, mean(self.correct as f64), mean(self.ce), mean(self.brier), recall,
            class_counts, self.predictions, self.confusion, self.ties, json_number(self.mass), json_number(self.minimum), json_number(self.events),
            self.reference_rows, self.reference_argmax_disagreements, json_number(self.maximum_reference_error),
            json_number(self.maximum_reference_error_over_bound), diagnostic_nulls_present)
    }
}
