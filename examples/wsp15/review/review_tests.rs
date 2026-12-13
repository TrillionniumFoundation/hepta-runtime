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
//! Behavioral witnesses for the pinned preview, not deployment tests.
use anyhow::{ensure, Result};
use hepta_runtime::mcp::weight_program::*;
use std::cell::Cell;

struct Host {
	gap: bool,
	held: Cell<usize>,
}
impl Backend for Host {
	fn replace(&self, old: &[u8], new: &[u8], shadow: &mut [u8], _: usize) -> Result<()> {
		ensure!(old == shadow, "stale");
		shadow.copy_from_slice(new);
		Ok(())
	}
	fn measure(&self, image: &[u8], data: Id) -> Result<Panel> {
		let source = image == [0u8; 8];
		let values = if source { [1i64, 3] } else { [2i64, 2] };
		if data == [2; 32] {
			self.held.set(self.held.get() + 1);
		}
		Ok(std::array::from_fn(|_| Scenario {
			lower: values[0].min(values[1]) << 32,
			unknown: u32::from(self.gap && source),
			retention_ok: true,
		}))
	}
}

fn policy() -> Policy {
	Policy {
		source: digest(&[0; 8]),
		development: [1; 32],
		holdout: [2; 32],
		development_end_ms: 0,
		holdout_start_ms: 1,
		max_writes: 2,
		max_l2: 60.,
		protected: vec![],
	}
}
fn run(gap: bool, b: f32) -> Result<(Option<Preview>, usize)> {
	let host = Host {
		gap,
		held: Cell::new(0),
	};
	let mut trial = [0u8; 8];
	trial[..4].copy_from_slice(&60f32.to_le_bytes());
	trial[4..].copy_from_slice(&b.to_le_bytes());
	let receipt = preview(&host, &policy(), &[0; 8], &[&trial])?;
	Ok((receipt, host.held.get()))
}

#[test]
fn min_then_difference_does_not_protect_each_readout() -> Result<()> {
	let (r, held) = run(false, 0.)?;
	let r = r.ok_or_else(|| anyhow::anyhow!("expected receipt"))?;
	assert_eq!((r.passes_offline, r.holdout_gain, held), (true, 1 << 32, 2));
	let componentwise = [2 - 1, 2 - 3];
	assert_eq!(componentwise, [1, -1]);
	Ok(())
}

#[test]
fn missing_source_alone_excludes_the_proposal() -> Result<()> {
	assert_eq!(run(true, 0.)?, (None, 0));
	Ok(())
}

#[test]
fn exact_radius_violation_hidden_by_binary64_energy_sum() -> Result<()> {
	// The true squared norm is 3600+2^-48. Multiplication by 2^48 is exact.
	let budget_squared = 3600u128 << 48;
	assert!(budget_squared + 1 > budget_squared);
	let (r, _) = run(false, 2f32.powi(-24))?;
	assert!(r.is_some_and(|r| r.passes_offline && r.writes == 2));
	Ok(())
}
