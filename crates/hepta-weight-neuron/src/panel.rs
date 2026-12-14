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

//! Bound, replay or build the fixed native offline neuron analysis.
use crate::model::{digest, floats, D};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hour {
	pub day: usize,
	pub phase: String,
	pub start_ms: i64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
	pub slot: usize,
	pub anchor: i64,
	pub y: i8,
	pub quotes: Vec<[i64; 3]>,
	pub pay: [[Option<f64>; 2]; 3],
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
	pub schema: String,
	pub base_sha256: String,
	pub adapter_sha256: String,
	pub settled_sha256: String,
	pub quote_clock: String,
	pub cache_sha256: Vec<String>,
	pub manifest_sha256: String,
	pub x_sha256: String,
	pub hours: Vec<Hour>,
	pub records: Vec<Record>,
}
pub struct Panel {
	pub meta: Meta,
	pub x: Vec<f32>,
	pub by_slot: Vec<Option<usize>>,
	pub sha: String,
}
pub fn hash_text(s: &str) -> bool {
	s.len() == 64
		&& s.bytes()
			.all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
impl Panel {
	pub fn parse(bytes: &[u8], expected: &str) -> Result<Self> {
		ensure!(
			(16..=64 * 1024 * 1024).contains(&bytes.len()) && &bytes[..8] == b"W18NDU01",
			"panel envelope"
		);
		ensure!(
			hash_text(expected) && digest(bytes) == expected,
			"complete panel identity"
		);
		let n = u64::from_le_bytes(bytes[8..16].try_into()?) as usize;
		ensure!(
			(2..=8 * 1024 * 1024).contains(&n) && n + 16 <= bytes.len(),
			"panel header extent"
		);
		let meta: Meta = serde_json::from_slice(&bytes[16..16 + n])?;
		ensure!(meta.schema == "hepta.wsp.ndu.panel.v1", "panel schema");
		ensure!(
			meta.quote_clock == "relative_to_anchor_ms",
			"explicit quote clock"
		);
		ensure!(
			[
				&meta.base_sha256,
				&meta.adapter_sha256,
				&meta.settled_sha256,
				&meta.manifest_sha256,
				&meta.x_sha256
			]
			.iter()
			.all(|s| hash_text(s))
				&& meta.cache_sha256.iter().all(|s| hash_text(s)),
			"panel source identities"
		);
		let hours = &meta.hours;
		ensure!(
			(3..=512).contains(&hours.len())
				&& hours
					.windows(2)
					.all(|h| h[0].start_ms + 3_600_000 <= h[1].start_ms),
			"chronological disjoint hours"
		);
		ensure!(
			hours.iter().all(|h| h.day < 366
				&& ["B", "C", "F"].contains(&h.phase.as_str())
				&& h.start_ms > 0),
			"hour metadata"
		);
		for phase in ["B", "C", "F"] {
			ensure!(hours.iter().any(|h| h.phase == phase), "missing split");
		}
		let max_b = hours
			.iter()
			.filter(|h| h.phase == "B")
			.map(|h| h.start_ms)
			.max()
			.context("B dates")?;
		let min_c = hours
			.iter()
			.filter(|h| h.phase == "C")
			.map(|h| h.start_ms)
			.min()
			.context("C dates")?;
		ensure!(max_b < min_c, "B must precede C");
		let mut dates = BTreeMap::new();
		let mut reverse = BTreeMap::new();
		for h in hours {
			let d = h.start_ms / 86_400_000;
			ensure!(
				*dates.entry(h.day).or_insert(d) == d
					&& *reverse.entry(d).or_insert(h.day) == h.day,
				"date mapping"
			);
		}
		ensure!(
			(1..=2048).contains(&meta.records.len())
				&& meta.records.windows(2).all(|r| r[0].slot < r[1].slot),
			"ordered unique records"
		);
		let mut by_slot = vec![None; hours.len() * 4];
		for (j, r) in meta.records.iter().enumerate() {
			ensure!(
				r.slot < by_slot.len() && (-1..=6).contains(&r.y),
				"record index or label"
			);
			let intended = hours[r.slot / 4].start_ms + (r.slot % 4) as i64 * 900_000 + 450_000;
			ensure!(
				(intended - 5000..=intended).contains(&r.anchor),
				"quarter midpoint quote clock"
			);
			ensure!(
				r.quotes.len() == 24 && r.quotes.windows(2).all(|q| q[0][0] < q[1][0]),
				"past quote chronology"
			);
			ensure!(
				r.quotes.iter().all(|q| (-900_000..=0).contains(&q[0])
					&& q[1] > 0 && q[2] >= q[1]
					&& q[2] <= 1_000_000_000_000),
				"past quote range"
			);
			ensure!(r.quotes[23][0] == 0, "last observed quote must be anchor");
			for p in r.pay {
				ensure!(
					p.iter()
						.all(|x| x.is_none_or(|v| v.is_finite() && v.abs() < 100_000.)),
					"settlement finite/range"
				);
				ensure!(
					p[0].is_some() == p[1].is_some() && p[1].is_none_or(|v| v >= 0.),
					"settlement pair"
				);
			}
			by_slot[r.slot] = Some(j);
		}
		let payload = &bytes[16 + n..];
		ensure!(
			payload.len() == meta.records.len() * 7 * D * 4 && digest(payload) == meta.x_sha256,
			"activation source identity"
		);
		let x = floats(payload)?;
		ensure!(x.iter().all(|v| v.abs() < 1000.), "activation range");
		Ok(Self {
			meta,
			x,
			by_slot,
			sha: expected.into(),
		})
	}
	pub fn record(&self, slot: usize) -> Option<&Record> {
		self.by_slot[slot].map(|j| &self.meta.records[j])
	}
	pub fn selected(&self, h: usize, phase: &str) -> bool {
		let a = &self.meta.hours[h];
		if phase == "F_later" {
			let cutoff = self
				.meta
				.hours
				.iter()
				.filter(|h| h.phase == "C")
				.map(|h| h.start_ms / 86_400_000)
				.max()
				.unwrap_or(i64::MAX);
			a.phase == "F" && a.start_ms / 86_400_000 > cutoff
		} else {
			a.phase == phase
		}
	}
	pub fn days(&self, phase: &str) -> Vec<usize> {
		self.meta
			.hours
			.iter()
			.enumerate()
			.filter(|(i, _)| self.selected(*i, phase))
			.map(|(_, h)| h.day)
			.collect::<BTreeSet<_>>()
			.into_iter()
			.collect()
	}
	pub fn spread(&self, j: usize) -> f64 {
		let q = self.meta.records[j].quotes[23];
		20_000. * (q[2] - q[1]) as f64 / (q[2] + q[1]) as f64
	}
	pub fn drift(&self, j: usize) -> f64 {
		let q = &self.meta.records[j].quotes;
		let span = (q[23][0] - q[0][0]) as f64 / 1000.;
		300. * 10_000. * (((q[23][1] + q[23][2]) as f64) / ((q[0][1] + q[0][2]) as f64)).ln()
			/ (span + 600.)
	}
}
