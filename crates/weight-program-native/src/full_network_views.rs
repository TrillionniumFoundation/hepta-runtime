// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Restricted views of an already admitted complete HeptaNeuron model.
//!
//! This module is not a substitute for the existing family/schema admission.
//! The caller first checks that admission, then uses these fixed paths. A
//! successful candidate must pass the same admission again. Protected identity
//! includes every JSON value, structure and numeric storage word outside the
//! explicit 244-word views. It is not merely a network/trunk hash.

use anyhow::{ensure, Context, Result};
use serde_json::{Number, Value};

pub(crate) const CHARGE_WORDS: usize = 48;
pub(crate) const HEAD_WORDS: usize = 196;
pub(crate) const NETWORK_WORDS: usize = 4324;
const HIDDEN: usize = 48;
const WIDTH: usize = 85;
const READOUT: usize = 4;
const WORD_LIMIT: f64 = 8192.0;

#[derive(Clone, Debug)]
pub(crate) struct FullNetworkWords {
	pub(crate) w1: Vec<Vec<f64>>,
	pub(crate) b1: Vec<f64>,
	pub(crate) charge_words: Vec<u64>,
	pub(crate) head_words: Vec<u64>,
}

fn word(value: &Value) -> Result<f64> {
	let value = value.as_f64().context("network word must be a number")?;
	ensure!(
		value.is_finite() && value.abs() <= WORD_LIMIT,
		"finite bounded network word required"
	);
	Ok(value)
}

fn vector(value: &Value, count: usize) -> Result<Vec<f64>> {
	let items = value.as_array().context("network vector required")?;
	ensure!(items.len() == count, "network vector length mismatch");
	items.iter().map(word).collect()
}

fn matrix(value: &Value, rows: usize, columns: usize) -> Result<Vec<Vec<f64>>> {
	let items = value.as_array().context("network matrix required")?;
	ensure!(items.len() == rows, "network matrix row mismatch");
	items.iter().map(|row| vector(row, columns)).collect()
}

/// Extracts only the two fixed editing views; no user-supplied JSON path exists.
pub(crate) fn views(model: &Value) -> Result<FullNetworkWords> {
	let network = model
		.get("network")
		.and_then(Value::as_object)
		.context("admitted complete network object required")?;
	let w1 = matrix(network.get("w1").context("missing w1")?, HIDDEN, WIDTH)?;
	let b1 = vector(network.get("b1").context("missing b1")?, HIDDEN)?;
	let w2 = matrix(network.get("w2").context("missing w2")?, READOUT, HIDDEN)?;
	let b2 = vector(network.get("b2").context("missing b2")?, READOUT)?;
	let charge_words = w1.iter().map(|row| row[3].to_bits()).collect();
	let mut head_words = Vec::with_capacity(HEAD_WORDS);
	for (weights, bias) in w2.iter().zip(&b2) {
		head_words.extend(weights.iter().map(|value| value.to_bits()));
		head_words.push(bias.to_bits());
	}
	Ok(FullNetworkWords {
		w1,
		b1,
		charge_words,
		head_words,
	})
}

fn each_editable_path(mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
	for row in 0..HIDDEN {
		visit(&format!("/network/w1/{row}/3"))?;
	}
	for row in 0..READOUT {
		for column in 0..HIDDEN {
			visit(&format!("/network/w2/{row}/{column}"))?;
		}
		visit(&format!("/network/b2/{row}"))?;
	}
	Ok(())
}

fn sorted_objects(value: Value) -> Value {
	match value {
		Value::Array(items) => Value::Array(items.into_iter().map(sorted_objects).collect()),
		Value::Object(items) => {
			let mut entries: Vec<_> = items.into_iter().collect();
			entries.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
			Value::Object(
				entries
					.into_iter()
					.map(|(key, value)| (key, sorted_objects(value)))
					.collect(),
			)
		}
		other => other,
	}
}

/// Canonical semantic data for protected-family binding. The enclosing hash
/// must include a domain tag and length-frame these bytes with all other inputs.
pub(crate) fn protected_semantics(model: &Value) -> Result<Value> {
	// This proves each of the fixed paths has the admitted shape and a bounded
	// numeric value before any marker replaces an editing slot.
	let _ = views(model)?;
	let mut masked = model.clone();
	each_editable_path(|path| {
		let cell = masked
			.pointer_mut(path)
			.context("missing restricted editing slot")?;
		ensure!(cell.is_number(), "restricted editing slot must be numeric");
		*cell = Value::Null;
		Ok(())
	})?;
	// Sort explicitly even if a different dependency enables preserve_order.
	Ok(sorted_objects(masked))
}

/// Value::PartialEq alone can erase the sign of floating zero. The number
/// comparison below also protects the admitted F64 bit pattern and canonical
/// number representation. Integer metadata is retained exactly by the latter.
fn exact_semantics_equal(left: &Value, right: &Value) -> bool {
	match (left, right) {
		(Value::Null, Value::Null) => true,
		(Value::Bool(a), Value::Bool(b)) => a == b,
		(Value::String(a), Value::String(b)) => a == b,
		(Value::Number(a), Value::Number(b)) => {
			a.to_string() == b.to_string()
				&& a.as_f64().map(f64::to_bits) == b.as_f64().map(f64::to_bits)
		}
		(Value::Array(a), Value::Array(b)) => {
			a.len() == b.len() && a.iter().zip(b).all(|(a, b)| exact_semantics_equal(a, b))
		}
		(Value::Object(a), Value::Object(b)) => {
			a.len() == b.len()
				&& a.iter().all(|(key, value)| {
					b.get(key)
						.is_some_and(|other| exact_semantics_equal(value, other))
				})
		}
		_ => false,
	}
}

pub(crate) fn same_protected_family(left: &Value, right: &Value) -> Result<()> {
	ensure!(
		exact_semantics_equal(&protected_semantics(left)?, &protected_semantics(right)?),
		"full model protected semantics changed"
	);
	Ok(())
}

fn set_word(model: &mut Value, path: &str, bits: u64) -> Result<()> {
	let value = f64::from_bits(bits);
	ensure!(
		value.is_finite() && value.abs() <= WORD_LIMIT,
		"finite bounded stored edit required"
	);
	let number = Number::from_f64(value).context("finite stored edit required")?;
	let slot = model
		.pointer_mut(path)
		.context("restricted slot missing while materializing")?;
	ensure!(slot.is_number(), "numeric restricted slot required");
	*slot = Value::Number(number);
	Ok(())
}

/// Builds a private candidate from the parent's complete parsed model. The
/// transaction does not publish this intermediate. All final stored words are
/// checked after serialize/readmission; the caller additionally rechecks the
/// complete model family/schema and exact budgets before native verification.
pub(crate) fn materialize(
	parent: &Value,
	charge_words: &[u64],
	head_words: &[u64],
) -> Result<Vec<u8>> {
	let _ = views(parent)?;
	ensure!(
		charge_words.len() == CHARGE_WORDS && head_words.len() == HEAD_WORDS,
		"all and only 244 stored editing words required"
	);
	let mut candidate = parent.clone();
	for (row, &bits) in charge_words.iter().enumerate() {
		set_word(&mut candidate, &format!("/network/w1/{row}/3"), bits)?;
	}
	for (row, words) in head_words.chunks_exact(HIDDEN + 1).enumerate() {
		for (column, &bits) in words[..HIDDEN].iter().enumerate() {
			set_word(&mut candidate, &format!("/network/w2/{row}/{column}"), bits)?;
		}
		set_word(&mut candidate, &format!("/network/b2/{row}"), words[HIDDEN])?;
	}
	same_protected_family(parent, &candidate)?;
	let bytes = serde_json::to_vec(&candidate)?;
	// The workspace serde_json dependency must have float_roundtrip enabled.
	// This JSON was generated by serde, so duplicate members cannot arise here.
	let reloaded: Value = serde_json::from_slice(&bytes)?;
	same_protected_family(parent, &reloaded)?;
	let actual = views(&reloaded)?;
	ensure!(
		actual.charge_words == charge_words && actual.head_words == head_words,
		"stored restricted words changed on JSON roundtrip"
	);
	ensure!(
		exact_semantics_equal(&candidate, &reloaded),
		"full candidate semantics changed on JSON roundtrip"
	);
	Ok(bytes)
}

pub(crate) fn numeric_leaf_count(value: &Value) -> Result<usize> {
	match value {
		Value::Number(_) => Ok(1),
		Value::Array(items) => items.iter().try_fold(0_usize, |count, item| {
			count
				.checked_add(numeric_leaf_count(item)?)
				.context("leaf count overflow")
		}),
		Value::Object(items) => items.values().try_fold(0_usize, |count, item| {
			count
				.checked_add(numeric_leaf_count(item)?)
				.context("leaf count overflow")
		}),
		_ => Ok(0),
	}
}

#[cfg(test)]
#[path = "full_network_views_tests.rs"]
mod full_network_views_tests;
