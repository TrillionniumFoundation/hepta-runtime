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

// Synthetic controls only. Private inputs never enter this module.
pub mod coupled {
	use super::*;
	const H: i64 = 1 << 24;
	const P: i64 = 1 << 26;

	pub fn tape(day: i64, flip: bool) -> Frozen {
		let n = 24;
		let mut x = vec![1602001i64, n, n];
		x.extend((0..n).map(|i| (day + i / 4) * 86_400_000 + i % 4));
		x.extend(0..n);
		for i in 0..n {
			for _ in 0..2 {
				let h = [-4 * H, -4 * H, -9 * H / 4, -H / 4, 7 * H / 4, 4 * H, 4 * H];
				x.extend(h);
				x.extend(h.into_iter().rev());
				let mut price = [0; 7];
				price[if i % 2 == 0 { 6 } else { 0 }] = P;
				x.extend(price);
			}
		}
		for s in 0..12 {
			for i in 0..n {
				let r = 2 * Q - (s % 4) * Q / 8;
				x.extend(if flip && s == 11 {
					[-r, -r]
				} else if i % 2 == 0 {
					[r, -r]
				} else {
					[-r, r]
				});
			}
		}
		let b: Vec<_> = x.into_iter().flat_map(i64::to_le_bytes).collect();
		Frozen::parse(&b, digest(&b)).unwrap()
	}

	// Two Q20 affine simplex heads in series. Independent coordinates make
	// single-head ablations and a joint edit directly comparable.
	type Image = [u8; 64];
	pub(super) struct Fixture {
		images: [Image; 4],
		dev: Frozen,
		held: Frozen,
	}
	const WRITES: usize = 4;
	const MAX_L2: f64 = 0.75;
	const LABELS: [&str; 3] = ["price_only", "calibration_only", "both"];
	fn image(price: i64, calibration: i64) -> Status<Image> {
		let mut b = [0; 64];
		for (slot, gain) in b.chunks_exact_mut(32).zip([price, calibration]) {
			slot.copy_from_slice(&encode([gain, 0, 0, 0, C - gain, 0, 0, 0])?);
		}
		Ok(b)
	}
	fn heads(bytes: &[u8]) -> Status<[[i64; 8]; 2]> {
		check(bytes.len() == 64, "head size")?;
		let p = decode(&bytes[..32])?;
		let c = decode(&bytes[32..])?;
		let mut q = [0; 8];
		for j in 0..8 {
			let product = c[0] * p[j];
			check(product % C == 0, "composition is not exact in Q20")?;
			q[j] = product / C + if j == 0 { 0 } else { c[j] };
		}
		encode(q)?;
		Ok([p, q])
	}

	impl Fixture {
		pub(super) fn new(flip: bool) -> anyhow::Result<Self> {
			let mut images = [[0; 64]; 4];
			for (i, slot) in images.iter_mut().enumerate() {
				let price = if i & 1 != 0 { C / 2 } else { C / 64 };
				let calibration = if i & 2 != 0 { C / 8 } else { C / 64 };
				*slot = image(price, calibration).map_err(anyhow::Error::msg)?;
			}
			Ok(Self {
				images,
				dev: tape(101, false),
				held: tape(108, flip),
			})
		}
		pub(super) fn tag(&self) -> String {
			let mut data = b"wsp16.synthetic.1".to_vec();
			for image in self.images {
				data.extend(digest(&image));
			}
			data.extend(self.dev.id());
			data.extend(self.held.id());
			data.extend(MAX_L2.to_le_bytes());
			data.extend((WRITES as u64).to_le_bytes());
			digest(&data).iter().map(|b| format!("{b:02x}")).collect()
		}

		pub(super) fn preview(&self) -> anyhow::Result<Value> {
			let base = &self.images[0];
			let policy = wp::Policy {
				source: digest(base),
				development: self.dev.id(),
				holdout: self.held.id(),
				development_end_ms: self.dev.last,
				holdout_start_ms: self.held.first,
				max_writes: WRITES,
				max_l2: MAX_L2,
				protected: Vec::new(),
			};
			let backend = Control {
				f: self,
				forward: Cell::new(0),
				reverse: Cell::new(0),
				panels: RefCell::new(Vec::new()),
			};
			let picks: Vec<_> = self.images[1..].iter().map(|img| &img[..]).collect();
			let preview = wp::preview(&backend, &policy, base, &picks)?
				.ok_or_else(|| anyhow::anyhow!("no selection"))?;
			ensure!(
				preview.candidate == digest(&self.images[3]) && preview.writes == WRITES,
				"unexpected winner"
			);
			ensure!(
				preview.restored == policy.source && digest(base) == policy.source,
				"original changed"
			);
			ensure!(
				backend.forward.get() == 4 && backend.reverse.get() == 4,
				"unpaired edits"
			);
			let records = backend.panels.into_inner();
			ensure!(
				records.len() == 6,
				"expected baseline, three trials and a single holdout pair"
			);
			for (row, expected) in records.iter().zip([0, 1, 2, 3, 0, 3]) {
				ensure!(row.1 == expected, "unintended candidate");
			}
			ensure!(
				records[..4].iter().all(|row| row.0 == self.dev.id())
					&& records[4..].iter().all(|row| row.0 == self.held.id()),
				"mixed evidence"
			);
			let gains = |before: &wp::Panel, after: &wp::Panel| -> anyhow::Result<[i64; 2]> {
				let mut worst = [i64::MAX; 2];
				for (k, (a, b)) in before.iter().zip(after).enumerate() {
					ensure!(
						a.unknown == 0 && b.unknown == 0,
						"unexpected missing quotes"
					);
					worst[k / 12] = worst[k / 12].min(b.lower - a.lower);
				}
				Ok(worst)
			};
			let mut dev = serde_json::Map::new();
			for (i, label) in LABELS.iter().enumerate() {
				let z = gains(&records[0].2, &records[i + 1].2)?;
				ensure!(
					(z[0] > 0) == (i != 1) && (z[1] > 0) == (i == 2),
					"ablation mismatch"
				);
				dev.insert((*label).to_string(), json!(z));
			}
			let holdout = gains(&records[4].2, &records[5].2)?;
			ensure!(
				preview.holdout_gain == holdout[0].min(holdout[1]),
				"holdout mismatch"
			);
			Ok(
				json!({"synthetic":true,"development":dev,"selected":"both","holdout":holdout,
                  "holdout_calls":2,"forward":backend.forward.get(),"reverse":backend.reverse.get(),
                  "passed_development":true,"passes_offline":preview.passes_offline,
                  "restored":true,"published":false}),
			)
		}
	}
	struct Control<'a> {
		f: &'a Fixture,
		forward: Cell<u32>,
		reverse: Cell<u32>,
		panels: RefCell<Vec<(Id, usize, wp::Panel)>>,
	}
	impl Control<'_> {
		fn index(&self, data: &[u8]) -> anyhow::Result<usize> {
			self.f
				.images
				.iter()
				.position(|b| b == data)
				.ok_or_else(|| anyhow::anyhow!("unbound image"))
		}
		fn compare(&self, t: &Frozen, image: &[u8]) -> Status<wp::Panel> {
			let before = heads(&self.f.images[0])?;
			let after = heads(image)?;
			let mut panel: wp::Panel = std::array::from_fn(|_| wp::Scenario {
				lower: 0,
				unknown: 0,
				retention_ok: false,
			});
			for side in 0..2 {
				// The anchors are exact one-hot Q26. Composing the heads in Q20
				// introduces no intermediate rounding in this synthetic fixture.
				let old = simulate(t, before[side])?;
				let new = simulate(t, after[side])?;
				let r = summarize(t, &old, &new, true)?;
				for i in 0..12 {
					panel[12 * side + i] = wp::Scenario {
						lower: r.lower[i],
						unknown: r.missing[i] as u32,
						retention_ok: r.eligible,
					};
				}
			}
			Ok(panel)
		}
	}
	impl wp::Backend for Control<'_> {
		fn replace(
			&self,
			old: &[u8],
			new: &[u8],
			shadow: &mut [u8],
			budget: usize,
		) -> anyhow::Result<()> {
			let (a, b) = (self.index(old)?, self.index(new)?);
			ensure!((a == 0) != (b == 0) && shadow == old, "unbound transition");
			let changed = old
				.chunks_exact(4)
				.zip(new.chunks_exact(4))
				.filter(|(a, b)| a != b)
				.count();
			ensure!(changed <= budget && budget == WRITES, "write bound");
			let mut stage = self.f.images[a];
			for start in [0, 32] {
				let block = start..start + 32;
				if old[block.clone()] != new[block.clone()] {
					replace_exact(
						&old[block.clone()],
						&new[block.clone()],
						&mut stage[block],
						2,
					)
					.map_err(anyhow::Error::msg)?;
				}
			}
			ensure!(stage == new, "readback mismatch");
			shadow.copy_from_slice(&stage);
			let count = if b == 0 { &self.reverse } else { &self.forward };
			count.set(count.get() + 1);
			Ok(())
		}
		fn measure(&self, image: &[u8], data: Id) -> anyhow::Result<wp::Panel> {
			let index = self.index(image)?;
			let tape = if data == self.f.dev.id() {
				&self.f.dev
			} else if data == self.f.held.id() {
				&self.f.held
			} else {
				anyhow::bail!("unknown panel")
			};
			let result = catch_unwind(AssertUnwindSafe(|| self.compare(tape, image)))
				.map_err(|_| anyhow::anyhow!("measurement panic"))?
				.map_err(anyhow::Error::msg)?;
			self.panels.borrow_mut().push((data, index, result.clone()));
			Ok(result)
		}
	}
}
