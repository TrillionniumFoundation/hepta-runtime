// Copyright 2026 Muvon Un Limited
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

//! Local, read-only MCP stdio subset over one pinned package. No tool takes a path.

use super::{check_panel, decode, digest, select, tape, validate, Request, MAX_BYTES, NAMES};
use anyhow::{bail, ensure, Result};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, value::RawValue, Value};
use std::{
	collections::BTreeSet,
	fs::File,
	io::{self, BufRead, Read, Write},
};

const MAX_LINE: u64 = 65536;
const PROTOCOL: &str = "2025-11-25";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
	jsonrpc: String,
	id: Option<Value>,
	method: String,
	params: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
	name: String,
	arguments: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
	source: String,
	bundle: String,
	candidate: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
	source: String,
	bundle: String,
	max_words: usize,
	fixed_words: Vec<usize>,
	require_forward: bool,
}

fn object<T: DeserializeOwned>(raw: &str) -> Result<T> {
	ensure!(raw.trim_start().starts_with('{'), "expected object");
	Ok(serde_json::from_str(raw)?)
}

fn tools() -> Value {
	let sha = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
	let annotations = json!({"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false,"idempotentHint":true});
	json!({"tools":[
        {"name":"wsp_inspect","description":"Read the frozen source, candidate digests, tensor-local edit counts and observation coverage.",
        "inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":annotations},
        {"name":"wsp_preview","description":"Reapply one frozen edit in memory, rescore supplied logits and verify the inverse.",
        "inputSchema":{"type":"object","properties":{"source":sha,"bundle":sha,"candidate":sha},
        "required":["source","bundle","candidate"],"additionalProperties":false},"annotations":annotations},
        {"name":"wsp_plan","description":"Rank admissible frozen proposals under a narrower changed-word budget and locked zero-based F32 body indices. No forward evidence is available.",
        "inputSchema":{"type":"object","properties":{"source":sha,"bundle":sha,
        "max_words":{"type":"integer","minimum":1,"maximum":2379},
        "fixed_words":{"type":"array","items":{"type":"integer","minimum":0,"maximum":2378},"maxItems":2379,"uniqueItems":true},
        "require_forward":{"type":"boolean"}},"required":["source","bundle","max_words","fixed_words","require_forward"],"additionalProperties":false},
        "annotations":annotations}]})
}

struct Entry {
	sha: String,
	changed: BTreeSet<usize>,
	counts: [usize; 6],
}

struct Frozen {
	pin: String,
	q: Request,
	entries: Vec<Entry>,
}

impl Frozen {
	fn load(raw: &[u8], pin: &str) -> Result<Self> {
		ensure!(digest(raw) == pin, "bundle digest");
		let q: Request = object(std::str::from_utf8(raw)?)?;
		let source = validate(&q)?;
		let mut entries = Vec::new();
		let mut seen = BTreeSet::new();
		for a in &q.arms {
			ensure!(seen.insert(&a.candidate_sha256), "duplicate candidate");
			let dst = decode(&a.candidate, &a.candidate_sha256)?;
			let (plan, counts) = tape(&source, &dst, &q.allowed_tensors, q.max_words)?;
			check_panel(&source, &dst, &q.rows, a)?;
			let mut changed = BTreeSet::new();
			for item in plan.chunks_exact(12) {
				changed.insert(u32::from_le_bytes(item[..4].try_into()?) as usize);
			}
			entries.push(Entry {
				sha: a.candidate_sha256.clone(),
				counts,
				changed,
			});
		}
		Ok(Self {
			pin: pin.into(),
			q,
			entries,
		})
	}

	fn bound(&self, source: &str, pin: &str) -> Result<()> {
		ensure!(
			source == self.q.source_sha256 && pin == self.pin,
			"binding changed"
		);
		Ok(())
	}

	fn call(&self, params: &str) -> Result<Value> {
		let call: Call = object(params)?;
		let args = call.arguments.as_deref().map_or("{}", RawValue::get);
		let mut data = match call.name.as_str() {
			"wsp_inspect" => {
				let _: Empty = object(args)?;
				let manifest = self
					.entries
					.iter()
					.map(
						|v| json!({"candidate":v.sha,"counts":v.counts,"changed_words":v.changed.len()}),
					)
					.collect::<Vec<_>>();
				json!({"candidates":manifest,"rows":self.q.rows.len(),"known":self.q.rows.iter().filter(|r|r.y>=0).count(),
                    "days":self.q.rows.chunk_by(|a,b|a.day==b.day).count(),"tensor_order":NAMES,
                    "allowed_tensors":self.q.allowed_tensors,"max_words":self.q.max_words})
			}
			"wsp_preview" => {
				let p: Preview = object(args)?;
				self.bound(&p.source, &p.bundle)?;
				ensure!(
					self.entries.iter().any(|e| e.sha == p.candidate),
					"unknown candidate"
				);
				let mut report = select(&self.q, |a| a.candidate_sha256 == p.candidate)?;
				// A preview cannot claim victory against the remaining arms.
				if let Some(o) = report.as_object_mut() {
					o.remove("offline_pick");
				}
				report
			}
			"wsp_plan" => {
				let p: Plan = object(args)?;
				self.bound(&p.source, &p.bundle)?;
				ensure!(
					(1..=self.q.max_words).contains(&p.max_words),
					"invalid restriction"
				);
				let fixed = p.fixed_words.iter().copied().collect::<BTreeSet<_>>();
				ensure!(
					fixed.len() == p.fixed_words.len() && fixed.iter().all(|i| *i < 2379),
					"unknown fixed word"
				);
				let permitted = self
					.entries
					.iter()
					.filter(|v| {
						!p.require_forward
							&& v.changed.len() <= p.max_words
							&& v.changed.is_disjoint(&fixed)
					})
					.map(|e| e.sha.as_str())
					.collect::<BTreeSet<_>>();
				let mut result =
					select(&self.q, |a| permitted.contains(a.candidate_sha256.as_str()))?;
				// Keep the plan compact. A preview returns the window breakdown.
				if let Some(reports) = result["reports"].as_array_mut() {
					for item in reports {
						if let Some(o) = item.as_object_mut() {
							o.remove("details");
						}
					}
				}
				result["decision"] = json!(if p.require_forward {
					"forward_unavailable"
				} else if permitted.is_empty() {
					"constraints_exclude_all"
				} else if result["offline_pick"].is_null() {
					"no_verified_candidate"
				} else {
					"offline_only"
				});
				result["excluded"] = json!(self.entries.len() - permitted.len());
				result
			}
			_ => bail!("unknown tool"),
		};
		data["source"] = json!(self.q.source_sha256);
		data["bundle"] = json!(self.pin);
		data["live_writes"] = json!(0);
		data["deployment_authorized"] = json!(false);
		data["model_forward_recomputed"] = json!(false);
		Ok(
			json!({"structuredContent":data,"content":[{"type":"text","text":serde_json::to_string(&data)?}],"isError":false}),
		)
	}
}

fn error(id: Value, code: i32, message: &str) -> Value {
	json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

#[derive(PartialEq)]
enum State {
	New,
	AwaitReady,
	Ready,
}

fn dispatch(f: &Frozen, state: &mut State, raw: &str) -> Option<Value> {
	let Ok(e) = object::<Envelope>(raw) else {
		return Some(if serde_json::from_str::<Value>(raw).is_err() {
			error(Value::Null, -32700, "Parse error")
		} else {
			error(Value::Null, -32600, "Invalid request")
		});
	};
	let params = e.params.as_deref().map_or("{}", RawValue::get);
	if e.jsonrpc != "2.0" {
		return Some(error(Value::Null, -32600, "Invalid request"));
	}
	let Some(id) = e.id else {
		if *state == State::AwaitReady
			&& e.method == "notifications/initialized"
			&& object::<Empty>(params).is_ok()
		{
			*state = State::Ready;
		}
		return None;
	};
	if !(id.is_string() || id.is_i64() || id.is_u64()) {
		return Some(error(Value::Null, -32600, "Invalid request id"));
	}
	let value = match e.method.as_str() {
		"ping" => Ok(json!({})),
		"initialize" if *state == State::New => {
			let Ok(meta) = object::<Value>(params) else {
				return Some(error(id, -32602, "Invalid initialization"));
			};
			if !meta["protocolVersion"].is_string()
				|| !meta["capabilities"].is_object()
				|| !meta["clientInfo"]["name"].is_string()
				|| !meta["clientInfo"]["version"].is_string()
			{
				return Some(error(id, -32602, "Invalid initialization"));
			}
			*state = State::AwaitReady;
			Ok(
				json!({"protocolVersion":PROTOCOL,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"wsp17","version":env!("CARGO_PKG_VERSION")}}),
			)
		}
		_ if *state != State::Ready => {
			return Some(error(id, -32600, "Complete initialization first"))
		}
		"tools/list" => object::<Empty>(params).map(|_| tools()),
		"tools/call" => f.call(params),
		_ => return Some(error(id, -32601, "Method not found")),
	};
	Some(match value {
		Ok(v) => json!({"jsonrpc":"2.0","id":id,"result":v}),
		Err(_) => error(
			id,
			-32602,
			"Tool unavailable, parameters invalid or evaluation rejected",
		),
	})
}

pub(super) fn serve(pin: &str, fd: u32) -> Result<()> {
	// The launching host supplies one regular file. RPC callers never name a file.
	ensure!(fd >= 3, "expected inherited file");
	let file = File::open(format!("/proc/self/fd/{fd}"))?;
	let meta = file.metadata()?;
	ensure!(
		meta.is_file() && meta.len() <= MAX_BYTES,
		"bundle size or type"
	);
	let mut bytes = Vec::new();
	file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
	ensure!(bytes.len() as u64 == meta.len(), "bundle changed");
	let frozen = Frozen::load(&bytes, pin)?;
	drop(bytes);
	let mut state = State::New;
	let mut input = io::stdin().lock();
	let mut output = io::stdout().lock();
	let mut row = Vec::new();
	loop {
		row.clear();
		let n = input
			.by_ref()
			.take(MAX_LINE + 1)
			.read_until(b'\n', &mut row)?;
		if n == 0 {
			return Ok(());
		}
		ensure!(
			n as u64 <= MAX_LINE && row.last() == Some(&b'\n'),
			"invalid frame"
		);
		if let Some(value) = dispatch(&frozen, &mut state, std::str::from_utf8(&row)?) {
			serde_json::to_writer(&mut output, &value)?;
			output.write_all(b"\n")?;
			output.flush()?;
		}
	}
}
