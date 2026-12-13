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

// In the isolated copy, this replaces the 12-scenario Backend implementation only.
// It uses the real Runtime's 24-entry panel, with an independent raw PRICE run.
#[cfg(runtime_host)]
impl wp::Backend for Offline {
	fn replace(
		&self,
		old: &[u8],
		new: &[u8],
		shadow: &mut [u8],
		budget: usize,
	) -> anyhow::Result<()> {
		Offline::replace(self, old, new, shadow, budget).map_err(anyhow::Error::msg)
	}
	fn measure(&self, bytes: &[u8], data: Id) -> anyhow::Result<wp::Panel> {
		let cal = self
			.checked_measure(bytes, data)
			.map_err(anyhow::Error::msg)?;
		let tape = if data == self.development.id {
			&self.development
		} else if data == self.holdout.id {
			&self.holdout
		} else {
			anyhow::bail!("unknown evidence")
		};
		let raw = simulate(tape, [C, 0, 0, 0, 0, 0, 0, 0]).map_err(anyhow::Error::msg)?;
		let readout = summarize(tape, &raw, &raw, true).map_err(anyhow::Error::msg)?;
		let mut panel: wp::Panel = std::array::from_fn(|_| wp::Scenario {
			lower: 0,
			unknown: 0,
			retention_ok: false,
		});
		anyhow::ensure!(panel.len() == 24, "expected 24 scenarios");
		for i in 0..12 {
			// The raw path has no dependency on the eight calibrated coefficients.
			panel[i] = wp::Scenario {
				lower: readout.lower[i],
				unknown: readout.missing[i] as u32,
				retention_ok: true,
			};
			panel[i + 12] = wp::Scenario {
				lower: cal.lower[i],
				unknown: cal.missing[i] as u32,
				retention_ok: cal.eligible,
			};
		}
		Ok(panel)
	}
}
