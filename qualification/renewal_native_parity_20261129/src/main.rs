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
//! Private qualification pipe; no MCP route, edit or source-authority grant.

use anyhow::{ensure, Result};
use hepta_renewal_exact_envelope_research::{complete_graph, exact_envelope};
use serde::Serialize;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const INPUT_CAP: u64 = 2 * 1024 * 1024;
const OUTPUT_CAP: usize = 32 * 1024 * 1024;

#[cfg(target_arch = "x86_64")]
fn observe_mode() -> Result<u32> {
	let mut value = 0_u32;
	// SAFETY: STMXCSR writes exactly four bytes to this live aligned u32.
	// This read-only observation changes neither mode nor memory outside it.
	unsafe {
		std::arch::asm!(
			"stmxcsr [{pointer}]",
			pointer = in(reg) &mut value,
			options(nostack, preserves_flags)
		);
	}
	ensure!(
		value & 0xe040 == 0,
		"native probe requires RN and gradual underflow"
	);
	Ok(value)
}

#[cfg(not(target_arch = "x86_64"))]
fn observe_mode() -> Result<u32> {
	anyhow::bail!("native parity currently requires x86_64")
}

struct BoundedOutput<W> {
	inner: W,
	written: usize,
}

impl<W: Write> Write for BoundedOutput<W> {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		if bytes.len() > OUTPUT_CAP.saturating_sub(self.written) {
			return Err(std::io::Error::other("private graph probe output cap"));
		}
		let count = self.inner.write(bytes)?;
		self.written += count;
		Ok(count)
	}

	fn flush(&mut self) -> std::io::Result<()> {
		self.inner.flush()
	}
}

#[derive(Serialize)]
struct Response {
	schema: &'static str,
	graph: complete_graph::CompleteGraph,
	envelope: exact_envelope::ExactEnvelope,
	compute_wall_seconds_before_output: f64,
	mxcsr_before: u32,
	mxcsr_after: u32,
	source_authority_granted: bool,
	weight_writes: usize,
	production_promotions: usize,
}

fn main() -> Result<()> {
	let started = Instant::now();
	let deadline = started + Duration::from_secs(30);
	let mxcsr_before = observe_mode()?;
	let mut input = String::new();
	std::io::stdin()
		.lock()
		.take(INPUT_CAP + 1)
		.read_to_string(&mut input)?;
	ensure!(input.len() as u64 <= INPUT_CAP, "private probe input cap");
	let request: complete_graph::GraphParams = serde_json::from_str(&input)?;
	let graph = complete_graph::generate_until(&request, deadline)?;
	let envelope = exact_envelope::evaluate_until(&graph, deadline)?;
	ensure!(
		Instant::now() < deadline,
		"private probe encoding admission"
	);
	let response = Response {
		schema: "hepta.renewal.private-native-graph-probe.v1",
		graph,
		envelope,
		compute_wall_seconds_before_output: started.elapsed().as_secs_f64(),
		mxcsr_before,
		mxcsr_after: observe_mode()?,
		source_authority_granted: false,
		weight_writes: 0,
		production_promotions: 0,
	};
	let mut output = BoundedOutput {
		inner: std::io::stdout().lock(),
		written: 0,
	};
	serde_json::to_writer(&mut output, &response)?;
	output.write_all(b"\n")?;
	output.flush()?;
	ensure!(Instant::now() < deadline, "private probe total deadline");
	Ok(())
}
