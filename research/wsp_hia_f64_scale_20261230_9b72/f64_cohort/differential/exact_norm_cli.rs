//! Bounded test transport only; numeric decisions are the unchanged production module.
// The actual module path below is explicit so no copied/reimplemented arithmetic is used.
#[path = "/tmp/hepta-wsp-v6/runtime/src/mcp/weight_norm_f64_arithmetic.rs"]
mod exact;

use std::io::{self, BufRead, Write};

fn word(text: &str) -> u64 {
    assert_eq!(text.len(), 16);
    u64::from_str_radix(text, 16).expect("declared hexadecimal word")
}

fn main() {
    let stdin = io::stdin();
    let mut output = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("declared input line");
        let parts: Vec<_> = line.split('|').collect();
        assert_eq!(parts.len(), 3);
        let id = parts[0];
        assert!(!id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'));
        let radius = f64::from_bits(word(parts[1]));
        let pairs: Vec<_> = if parts[2].is_empty() {
            Vec::new()
        } else {
            parts[2].split(';').map(|pair| {
                let values: Vec<_> = pair.split(',').collect();
                assert_eq!(values.len(), 2);
                (f64::from_bits(word(values[0])), f64::from_bits(word(values[1])))
            }).collect()
        };
        match exact::check_pairs(pairs, radius) {
            Ok(budget) => writeln!(output,
                "{}\tOK\t{}\t{}\t{}\t{}\t{}\t{}\t{:016x}",
                id, budget.within_budget, budget.elements_checked, budget.radius_f64_bits,
                budget.squared_update_unit_exponent, budget.squared_update_units_hex,
                budget.arithmetic, budget.maximum_update_l2_norm.to_bits()).unwrap(),
            Err(error) => writeln!(output, "{}\tERR\t{}", id, error).unwrap(),
        }
        output.flush().unwrap();
    }
}
