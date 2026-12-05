// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Reject duplicate JSON keys before typed certificate decoding.

use anyhow::Result;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Number, Value};
use std::fmt;

struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
		struct V;
		impl<'de> Visitor<'de> for V {
			type Value = Unique;
			fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				f.write_str("unique-key JSON")
			}
			fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
				Ok(Unique(Value::Bool(v)))
			}
			fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
				Ok(Unique(Value::Number(v.into())))
			}
			fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
				Ok(Unique(Value::Number(v.into())))
			}
			fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
				Number::from_f64(v)
					.map(|n| Unique(Value::Number(n)))
					.ok_or_else(|| E::custom("nonfinite JSON"))
			}
			fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
				Ok(Unique(Value::String(v.to_owned())))
			}
			fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Unique, E> {
				Ok(Unique(Value::String(v)))
			}
			fn visit_none<E: de::Error>(self) -> std::result::Result<Unique, E> {
				Ok(Unique(Value::Null))
			}
			fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
				Ok(Unique(Value::Null))
			}
			fn visit_seq<A: SeqAccess<'de>>(
				self,
				mut seq: A,
			) -> std::result::Result<Unique, A::Error> {
				let mut values = Vec::new();
				while let Some(Unique(v)) = seq.next_element()? {
					values.push(v);
				}
				Ok(Unique(Value::Array(values)))
			}
			fn visit_map<A: MapAccess<'de>>(
				self,
				mut map: A,
			) -> std::result::Result<Unique, A::Error> {
				let mut values = Map::new();
				while let Some(key) = map.next_key::<String>()? {
					if values.contains_key(&key) {
						return Err(de::Error::custom("duplicate JSON key"));
					}
					let Unique(value) = map.next_value()?;
					values.insert(key, value);
				}
				Ok(Unique(Value::Object(values)))
			}
		}
		deserializer.deserialize_any(V)
	}
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
	let Unique(value): Unique = serde_json::from_slice(raw)?;
	Ok(serde_json::from_value(value)?)
}
