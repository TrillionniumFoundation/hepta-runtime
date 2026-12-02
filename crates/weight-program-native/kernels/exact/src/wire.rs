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

//! A bounded little-endian word format, with no host float parsing.
use crate::{Edge, Error, Graph, Node, Result, MAX_POLICIES, MAX_STATES};

pub const MAGIC: &[u8; 8] = b"HNDAG001";
pub const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;

struct Reader<'a> {
	bytes: &'a [u8],
	position: usize,
}

impl<'a> Reader<'a> {
	fn take(&mut self, count: usize) -> Result<&'a [u8]> {
		let end = self.position.checked_add(count).ok_or(Error::Overflow)?;
		let bytes = self
			.bytes
			.get(self.position..end)
			.ok_or(Error::Invalid("truncated wire input"))?;
		self.position = end;
		Ok(bytes)
	}
	fn u8(&mut self) -> Result<u8> {
		Ok(self.take(1)?[0])
	}
	fn u32(&mut self) -> Result<u32> {
		Ok(u32::from_le_bytes(
			self.take(4)?
				.try_into()
				.map_err(|_| Error::Invalid("u32 width"))?,
		))
	}
	fn u64(&mut self) -> Result<u64> {
		Ok(u64::from_le_bytes(
			self.take(8)?
				.try_into()
				.map_err(|_| Error::Invalid("u64 width"))?,
		))
	}
	fn zero(&mut self, count: usize) -> Result<()> {
		if self.take(count)?.iter().any(|&byte| byte != 0) {
			return Err(Error::Invalid("reserved bytes must be zero"));
		}
		Ok(())
	}
}

pub fn decode(bytes: &[u8]) -> Result<(Graph, Vec<Vec<u8>>)> {
	if bytes.len() > MAX_INPUT_BYTES {
		return Err(Error::Invalid("wire byte limit"));
	}
	let mut reader = Reader { bytes, position: 0 };
	if reader.take(8)? != MAGIC {
		return Err(Error::Invalid("wire magic"));
	}
	let n = reader.u32()? as usize;
	let initial = reader.u32()? as usize;
	let policies = usize::from(reader.u8()?);
	reader.zero(3)?;
	if n == 0 || n > MAX_STATES || initial >= n || policies == 0 || policies > MAX_POLICIES {
		return Err(Error::Invalid("wire dimensions"));
	}
	let mut order = Vec::with_capacity(n);
	for _ in 0..n {
		order.push(reader.u32()? as usize);
	}
	let mut nodes = Vec::with_capacity(n);
	for _ in 0..n {
		let tick = reader.u8()?;
		let mask = reader.u8()?;
		reader.zero(2)?;
		let mut terminal_words = [0u64; 6];
		for word in &mut terminal_words {
			*word = reader.u64()?;
		}
		let mut edges: [Vec<Edge>; 3] = std::array::from_fn(|_| Vec::new());
		for outgoing in &mut edges {
			let count = usize::from(reader.u8()?);
			reader.zero(3)?;
			if count > 3 {
				return Err(Error::Invalid("wire branch count"));
			}
			for _ in 0..count {
				outgoing.push(Edge {
					probability_word: reader.u64()?,
					after: reader.u32()? as usize,
					fee_word: reader.u64()?,
				});
			}
		}
		nodes.push(Node {
			tick,
			mask,
			terminal_words,
			edges,
		});
	}
	let mut actions = Vec::with_capacity(policies);
	for _ in 0..policies {
		actions.push(reader.take(n)?.to_vec());
	}
	if reader.position != bytes.len() {
		return Err(Error::Invalid("trailing wire input"));
	}
	let graph = Graph::new(nodes, order, initial)?;
	for policy in &actions {
		graph.validate_actions(policy)?;
	}
	Ok((graph, actions))
}
