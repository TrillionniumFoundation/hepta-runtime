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
//
//! Observe the original HostProcessesParams serde projection on JSONL inputs.
//! The source identity and exact original struct are preserved alongside this file.
//! JsonSchema is omitted because it does not participate in deserialization.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, Write};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostProcessesParams {
	pub host: String,
	#[serde(default)]
	pub after_pid: Option<u32>,
	/// At most 128 process records per response.
	#[serde(default)]
	pub limit: Option<u16>,
}

fn observe(input: &str) -> serde_json::Result<Value> {
	let value: Value = match serde_json::from_str(input) {
		Ok(value) => value,
		Err(error) => {
			return Ok(json!({
				"canonical_json": null,
				"input_is_map": null,
				"ok": false,
				"error_stage": "json_parse",
				"error": error.to_string(),
			}));
		}
	};
	let canonical_json = serde_json::to_string(&value)?;
	let input_is_map = value.is_object();
	let result = match serde_json::from_value::<HostProcessesParams>(value) {
		Ok(params) => json!({
			"canonical_json": canonical_json,
			"input_is_map": input_is_map,
			"ok": true,
			"value": {
				"host": params.host,
				"after_pid": params.after_pid.unwrap_or(0),
				"limit": params.limit.unwrap_or(64).clamp(1, 128),
			},
		}),
		Err(error) => json!({
			"canonical_json": canonical_json,
			"input_is_map": input_is_map,
			"ok": false,
			"error_stage": "params",
			"error": error.to_string(),
		}),
	};
	Ok(result)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let mut outgoing = std::io::BufWriter::new(std::io::stdout().lock());
	if args.as_slice() == ["--metadata"] {
		let metadata: Value = serde_json::from_str(include_str!("source.json"))?;
		serde_json::to_writer(&mut outgoing, &metadata)?;
		outgoing.write_all(b"\n")?;
		outgoing.flush()?;
		return Ok(());
	}
	if !args.is_empty() {
		return Err("usage: hia-host-processes-params-oracle [--metadata]".into());
	}
	for input in std::io::stdin().lock().lines() {
		serde_json::to_writer(&mut outgoing, &observe(&input?)?)?;
		outgoing.write_all(b"\n")?;
	}
	outgoing.flush()?;
	Ok(())
}
