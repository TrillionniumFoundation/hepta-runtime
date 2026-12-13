// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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

#[cfg(not(all(
	runtime_host,
	wsp16_dispatch_test,
	debug_assertions,
	not(feature = "remote-fs")
)))]
compile_error!("This adapter only supports the isolated test configuration");
// Test harness extension to the offline WSP16 module. Never built into a deployed service.
use anyhow::ensure;
use rmcp::schemars;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::OnceLock;

kernel!("route16", route16);

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Request {
	#[schemars(length(min = 64, max = 64))]
	/// Digest of an offline plan enrolled by the trusted fixture process.
	pub plan_sha256: String,
}

struct Binding {
	model: Offline,
	continuation: [i64; 12],
	fault: bool,
}
enum Plan {
	Frozen(Box<Binding>),
	Coupled(Box<coupled::Fixture>),
}
static FIXED: OnceLock<BTreeMap<String, Plan>> = OnceLock::new();

/// Only the trusted test process can construct an operation. No wire operation installs one.
pub struct Enrollment {
	pub model: Offline,
	pub ordered_v: [i64; 12],
	pub inject_failure: bool,
}
pub fn install(entries: Vec<Enrollment>) -> anyhow::Result<Vec<String>> {
	ensure!(
		!entries.is_empty() && entries.len() <= 6,
		"bounded plan set"
	);
	let mut table = BTreeMap::new();
	let mut tags = Vec::new();
	for entry in entries {
		let p = &entry.model.policy;
		let mut data = b"wsp16.dispatch.offline.1".to_vec();
		for id in [p.source, p.candidate, p.development, p.holdout] {
			data.extend(id);
		}
		data.extend((p.writes as u64).to_le_bytes());
		data.extend(p.max_l2.to_le_bytes());
		data.extend([
			p.floor_sixteenths,
			p.preserve_center as u8,
			entry.inject_failure as u8,
		]);
		for x in entry.ordered_v {
			data.extend(x.to_le_bytes());
		}
		let key: String = digest(&data).iter().map(|b| format!("{b:02x}")).collect();
		tags.push(key.clone());
		ensure!(
			table
				.insert(
					key,
					Plan::Frozen(Box::new(Binding {
						model: entry.model,
						continuation: entry.ordered_v,
						fault: entry.inject_failure
					}))
				)
				.is_none(),
			"duplicate plan"
		);
	}
	// These two public controls have fixed synthetic inputs and distinct capabilities.
	for flip in [false, true] {
		let fixture = coupled::Fixture::new(flip)?;
		let key = fixture.tag();
		tags.push(key.clone());
		ensure!(
			table
				.insert(key, Plan::Coupled(Box::new(fixture)))
				.is_none(),
			"duplicate fixture"
		);
	}
	FIXED
		.set(table)
		.map_err(|_| anyhow::anyhow!("registry already fixed"))?;
	Ok(tags)
}

struct Observed<'a> {
	host: &'a Offline,
	fault: bool,
	forward: Cell<u32>,
	reverse: Cell<u32>,
	held: Cell<u32>,
	panels: RefCell<Vec<wp::Panel>>,
}
impl wp::Backend for Observed<'_> {
	fn replace(
		&self,
		old: &[u8],
		new: &[u8],
		buffer: &mut [u8],
		budget: usize,
	) -> anyhow::Result<()> {
		wp::Backend::replace(self.host, old, new, buffer, budget)?;
		ensure!(buffer == new, "readback");
		let counter = if new == self.host.base {
			&self.reverse
		} else {
			&self.forward
		};
		counter.set(counter.get() + 1);
		Ok(())
	}
	fn measure(&self, bytes: &[u8], data: Id) -> anyhow::Result<wp::Panel> {
		if data == self.host.holdout.id {
			self.held.set(self.held.get() + 1);
		}
		let result = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<wp::Panel> {
			ensure!(
				!(self.fault && bytes == self.host.proposal),
				"injected measurement fault"
			);
			wp::Backend::measure(self.host, bytes, data)
		}))
		.map_err(|_| anyhow::anyhow!("measurement panic"))??;
		self.panels.borrow_mut().push(result.clone());
		Ok(result)
	}
}

fn evaluate(entry: &Binding) -> anyhow::Result<Value> {
	let h = &entry.model;
	let p = &h.policy;
	ensure!(p.preserve_center, "center lock required");
	let a = decode(&h.base).map_err(anyhow::Error::msg)?;
	let b = decode(&h.proposal).map_err(anyhow::Error::msg)?;
	let old = simulate(&h.development, a).map_err(anyhow::Error::msg)?;
	let mut args = vec![
		16031,
		2,
		1,
		1,
		1,
		p.floor_sixteenths as i64,
		C / 8,
		h.development.indices.len() as i64,
		old.calls,
		old.puts,
	];
	args.extend(a);
	args.extend(b);
	args.extend(entry.continuation);
	let mut route = [0; 8];
	invoke(route16, &args, &mut route).map_err(anyhow::Error::msg)?;
	if route[0] != 13 {
		return Ok(
			json!({"verdict":"denied_before_shadow","route":route[0],"forward":0,"reverse":0,
                       "holdout_calls":0,"restored":digest(&h.base)==p.source,"published":false}),
		);
	}
	let policy = wp::Policy {
		source: p.source,
		development: p.development,
		holdout: p.holdout,
		development_end_ms: h.development.last,
		holdout_start_ms: h.holdout.first,
		max_writes: p.writes,
		max_l2: p.max_l2,
		protected: Vec::new(),
	};
	let audit = Observed {
		host: h,
		fault: entry.fault,
		forward: Cell::new(0),
		reverse: Cell::new(0),
		held: Cell::new(0),
		panels: RefCell::new(Vec::new()),
	};
	let result = wp::preview(&audit, &policy, &h.base, &[&h.proposal]);
	ensure!(
		audit.forward.get() == 1
			&& audit.reverse.get() == 1
			&& audit.held.get() == 0
			&& digest(&h.base) == p.source,
		"preview isolation invariant"
	);
	if entry.fault {
		ensure!(result.is_err(), "failure did not propagate");
		return Ok(
			json!({"verdict":"measurement_error_rolled_back","forward":1,"reverse":1,
                        "route":13,"holdout_calls":0,"restored":true,"published":false}),
		);
	}
	// Raw rows have paired gain zero. The unchanged Runtime gate must reject.
	ensure!(result?.is_none(), "unexpected nonzero raw improvement");
	let panels = audit.panels.into_inner();
	ensure!(
		panels.len() == 2 && panels[0][..12] == panels[1][..12],
		"raw panel changed"
	);
	let gains: Vec<_> = panels[0]
		.iter()
		.zip(panels[1].iter())
		.map(|(a, b)| b.lower - a.lower)
		.collect();
	let raw_ok = panels[1][..12]
		.iter()
		.all(|v| v.unknown == 0 && v.lower > 0 && v.retention_ok);
	let cal_ok = panels[1][12..]
		.iter()
		.all(|v| v.unknown == 0 && v.lower > 0 && v.retention_ok);
	Ok(
		json!({"verdict":"declined_development","route":13,"forward":1,"reverse":1,
             "holdout_calls":0,"raw_rows":12,"calibrated_rows":12,"raw_equal":true,
             "raw_valid":raw_ok,"calibrated_valid":cal_ok,"worst_raw_gain":gains[..12].iter().min(),
             "worst_calibrated_gain":gains[12..].iter().min(),"restored":true,"published":false}),
	)
}

pub async fn dispatch(request: Request) -> Result<String, String> {
	let entry = FIXED
		.get()
		.and_then(|m| m.get(&request.plan_sha256))
		.ok_or("plan unavailable")?;
	let result = tokio::task::spawn_blocking(move || match entry {
		Plan::Frozen(x) => evaluate(x),
		Plan::Coupled(x) => x.preview(),
	})
	.await
	.map_err(|_| "isolated worker failed")?
	.map_err(|_| "isolated transaction failed")?;
	Ok(result.to_string())
}
