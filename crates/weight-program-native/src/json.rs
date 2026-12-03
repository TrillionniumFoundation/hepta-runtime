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

//! Duplicate-free JSON admission and explicitly framed content identities.
use anyhow::{bail, Context, Result};
use serde::de::{Error as DeError, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};
use std::fmt;

struct Unique(Value);
struct UniqueVisitor;
impl<'de> Visitor<'de> for UniqueVisitor {
	type Value = Unique;
	fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
		f.write_str("JSON without duplicate members")
	}
	fn visit_unit<E: DeError>(self) -> std::result::Result<Unique, E> {
		Ok(Unique(Value::Null))
	}
	fn visit_none<E: DeError>(self) -> std::result::Result<Unique, E> {
		self.visit_unit()
	}
	fn visit_bool<E: DeError>(self, x: bool) -> std::result::Result<Unique, E> {
		Ok(Unique(json!(x)))
	}
	fn visit_i64<E: DeError>(self, x: i64) -> std::result::Result<Unique, E> {
		Ok(Unique(Value::Number(Number::from(x))))
	}
	fn visit_u64<E: DeError>(self, x: u64) -> std::result::Result<Unique, E> {
		Ok(Unique(Value::Number(Number::from(x))))
	}
	fn visit_f64<E: DeError>(self, x: f64) -> std::result::Result<Unique, E> {
		Number::from_f64(x)
			.map(|v| Unique(Value::Number(v)))
			.ok_or_else(|| E::custom("nonfinite JSON"))
	}
	fn visit_str<E: DeError>(self, x: &str) -> std::result::Result<Unique, E> {
		Ok(Unique(json!(x)))
	}
	fn visit_string<E: DeError>(self, x: String) -> std::result::Result<Unique, E> {
		Ok(Unique(Value::String(x)))
	}
	fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Unique, A::Error> {
		let mut v = Vec::new();
		while let Some(Unique(x)) = a.next_element::<Unique>()? {
			v.push(x);
		}
		Ok(Unique(Value::Array(v)))
	}
	fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Unique, A::Error> {
		let mut m = Map::new();
		while let Some((k, Unique(v))) = a.next_entry::<String, Unique>()? {
			if m.contains_key(&k) {
				return Err(A::Error::custom("duplicate JSON member"));
			}
			m.insert(k, v);
		}
		Ok(Unique(Value::Object(m)))
	}
}
impl<'de> Deserialize<'de> for Unique {
	fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
		d.deserialize_any(UniqueVisitor)
	}
}
pub fn parse(bytes: &[u8]) -> Result<Value> {
	let value: Unique = serde_json::from_slice(bytes).context("duplicate or invalid JSON")?;
	Ok(value.0)
}
pub fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
pub fn valid_sha(text: &str) -> bool {
	text.len() == 64
		&& text
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn bind(bytes: &[u8], expected: &str) -> Result<String> {
	let actual = sha(bytes);
	if !valid_sha(expected) || actual != expected {
		bail!("complete SHA-256 binding mismatch");
	}
	Ok(actual)
}
pub fn unhex(text: &str, max: usize) -> Result<Vec<u8>> {
	if !text.len().is_multiple_of(2) || text.len() / 2 > max {
		bail!("bounded complete hexadecimal bytes required");
	}
	text.as_bytes()
		.as_chunks::<2>()
		.0
		.iter()
		.map(|pair| {
			let digit = |b: u8| -> Result<u8> {
				match b {
					b'0'..=b'9' => Ok(b - b'0'),
					b'a'..=b'f' => Ok(b - b'a' + 10),
					_ => bail!("lowercase hexadecimal required"),
				}
			};
			Ok(digit(pair[0])? * 16 + digit(pair[1])?)
		})
		.collect()
}
pub fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn word(text: &str) -> Result<u64> {
	if text.len() != 16
		|| !text
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
		bail!("16 lowercase hexadecimal digits required");
	}
	Ok(u64::from_str_radix(text, 16)?)
}
pub fn f64_word(text: &str) -> Result<f64> {
	let value = f64::from_bits(word(text)?);
	if !value.is_finite() {
		bail!("finite binary64 word required");
	}
	Ok(value)
}
pub fn f32_word(text: &str) -> Result<f32> {
	if text.len() != 8 {
		bail!("8 hexadecimal digits required for binary32");
	}
	let bytes = unhex(text, 4)?;
	let word = u32::from_str_radix(text, 16)?;
	if bytes.len() != 4 || !f32::from_bits(word).is_finite() {
		bail!("finite binary32 word required");
	}
	Ok(f32::from_bits(word))
}
pub fn framed_sha(domain: &str, parts: &[&[u8]]) -> String {
	let mut hash = Sha256::new();
	hash.update((domain.len() as u64).to_le_bytes());
	hash.update(domain.as_bytes());
	hash.update((parts.len() as u64).to_le_bytes());
	for p in parts {
		hash.update((p.len() as u64).to_le_bytes());
		hash.update(p);
	}
	hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
/// Sorted object traversal retains paths, node kinds, and every numerical leaf.
pub fn numeric_leaves(value: &Value) -> Result<Vec<(String, u64)>> {
	fn visit(v: &Value, path: &str, out: &mut Vec<(String, u64)>) -> Result<()> {
		match v {
			Value::Number(n) => {
				let x = n.as_f64().context("JSON number is not finite F64")?;
				if !x.is_finite() {
					bail!("nonfinite JSON number");
				}
				out.push((path.to_owned(), x.to_bits()));
			}
			Value::Array(a) => {
				for (i, x) in a.iter().enumerate() {
					visit(x, &format!("{path}/{i}"), out)?;
				}
			}
			Value::Object(m) => {
				for (k, x) in m {
					let k = k.replace('~', "~0").replace('/', "~1");
					visit(x, &format!("{path}/{k}"), out)?;
				}
			}
			_ => {}
		}
		Ok(())
	}
	let mut out = Vec::new();
	visit(value, "", &mut out)?;
	Ok(out)
}
