// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Lossless sorted membership storage. This supplies names, never content authority.
use super::*;

const BLOCK: usize = 32;
const PATCH: u8 = 254;
const RAW: u8 = 255;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Names {
	blocks: Vec<u32>,
	data: Vec<u8>,
	count: usize,
}

fn append_integer(output: &mut Vec<u8>, mut value: usize) {
	loop {
		let byte = (value & 127) as u8;
		value >>= 7;
		output.push(byte | if value == 0 { 0 } else { 128 });
		if value == 0 {
			break;
		}
	}
}

fn integer(input: &[u8], at: &mut usize) -> Result<usize> {
	let mut value = 0u64;
	for shift in (0..70).step_by(7) {
		let byte = *input.get(*at).context("inventory name integer truncated")?;
		*at += 1;
		if shift == 63 && byte > 1 {
			bail!("inventory name integer overflow");
		}
		value |= u64::from(byte & 127) << shift;
		if byte < 128 {
			return value
				.try_into()
				.context("inventory name integer exceeds address space");
		}
	}
	bail!("inventory name integer overflow")
}

fn is_hex_name(bytes: &[u8]) -> bool {
	bytes
		.iter()
		.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte) || *byte == b'-')
}

fn packed_length(bytes: &[u8]) -> usize {
	(bytes.len()
		+ bytes
			.iter()
			.filter(|byte| matches!(**byte, b'f' | b'-'))
			.count())
	.div_ceil(2)
}

fn append_packed(output: &mut Vec<u8>, bytes: &[u8]) {
	let mut high = None;
	let mut nibble = |value: u8| {
		if let Some(before) = high.take() {
			output.push(before << 4 | value);
		} else {
			high = Some(value);
		}
	};
	for byte in bytes {
		match *byte {
			b'0'..=b'9' => nibble(*byte - b'0'),
			b'a'..=b'e' => nibble(*byte - b'a' + 10),
			b'f' => {
				nibble(15);
				nibble(0);
			}
			b'-' => {
				nibble(15);
				nibble(1);
			}
			_ => unreachable!("packed names are selected only after alphabet validation"),
		}
	}
	if let Some(before) = high {
		output.push(before << 4);
	}
}

fn packed(input: &[u8], at: &mut usize, count: usize, mut emit: impl FnMut(u8)) -> Result<()> {
	let begin = *at;
	let mut used = 0usize;
	let mut nibble = || -> Result<u8> {
		let byte = *input
			.get(begin + used / 2)
			.context("inventory packed name truncated")?;
		let value = if used.is_multiple_of(2) {
			byte >> 4
		} else {
			byte & 15
		};
		used += 1;
		Ok(value)
	};
	for _ in 0..count {
		let value = match nibble()? {
			value @ 0..=9 => b'0' + value,
			value @ 10..=14 => b'a' + value - 10,
			15 => match nibble()? {
				0 => b'f',
				1 => b'-',
				_ => bail!("inventory packed name escape invalid"),
			},
			_ => unreachable!(),
		};
		emit(value);
	}
	if !used.is_multiple_of(2) && input[begin + used / 2] & 15 != 0 {
		bail!("inventory packed name padding invalid");
	}
	*at = begin + used.div_ceil(2);
	Ok(())
}

fn encode(previous: &[u8], name: &[u8], first: bool, output: &mut Vec<u8>) {
	output.clear();
	let prefix = if first {
		0
	} else {
		previous
			.iter()
			.zip(name)
			.take_while(|(one, two)| one == two)
			.count()
	};
	let suffix = &name[prefix..];
	let compact = prefix < usize::from(PATCH) && suffix.len() < 255 && is_hex_name(suffix);
	let prefix_bytes = if compact {
		2 + packed_length(suffix)
	} else {
		usize::MAX
	};
	if !first && previous.len() == name.len() && name.len() <= 31 && is_hex_name(name) {
		let mut mask = 0usize;
		let mut changes = [0u8; 31];
		let mut count = 0;
		for (index, (one, two)) in previous.iter().zip(name).enumerate() {
			if one != two {
				mask |= 1 << index;
				changes[count] = *two;
				count += 1;
			}
		}
		let integer_bytes = (usize::BITS - mask.leading_zeros()).max(1).div_ceil(7) as usize;
		if mask != 0 && 1 + integer_bytes + packed_length(&changes[..count]) < prefix_bytes {
			output.push(PATCH);
			append_integer(output, mask);
			append_packed(output, &changes[..count]);
			return;
		}
	}
	if compact {
		output.extend_from_slice(&[prefix as u8, suffix.len() as u8]);
		append_packed(output, suffix);
	} else {
		output.push(RAW);
		append_integer(output, prefix);
		append_integer(output, suffix.len());
		output.extend_from_slice(suffix);
	}
}

impl Names {
	pub(super) fn from_sorted(
		names: Vec<String>,
		budget: &Budget,
		memory_limit: usize,
		mut reserve: impl FnMut(usize) -> Result<()>,
	) -> Result<Self> {
		let count = names.len();
		let source_slots =
			std::mem::size_of::<Vec<String>>() + names.capacity() * std::mem::size_of::<String>();
		let mut source_strings = names.iter().map(String::capacity).sum::<usize>();
		let mut result = Self {
			blocks: Vec::new(),
			data: Vec::new(),
			count,
		};
		let mut previous = String::new();
		let mut encoded = Vec::new();
		let mut input = names.into_iter();
		for index in 0..count {
			budget.check()?;
			let name = input.next().context("inventory source name missing")?;
			let id = name
				.strip_suffix(".json")
				.context("invalid inventory identity")?;
			let previous_id = previous.strip_suffix(".json").unwrap_or("");
			encode(
				previous_id.as_bytes(),
				id.as_bytes(),
				index.is_multiple_of(BLOCK),
				&mut encoded,
			);
			let block_add = usize::from(index.is_multiple_of(BLOCK));
			let blocks_needed = result.blocks.len() + block_add;
			let data_needed = result
				.data
				.len()
				.checked_add(encoded.len())
				.context("inventory name byte overflow")?;
			let transient = source_slots
				.checked_add(source_strings)
				.and_then(|bytes| bytes.checked_add(previous.capacity()))
				.and_then(|bytes| bytes.checked_add(encoded.capacity()))
				.context("inventory name construction byte overflow")?;
			let projected = transient
				+ 2 * std::mem::size_of::<usize>()
				+ std::mem::size_of::<Self>()
				+ blocks_needed.max(result.blocks.capacity()) * std::mem::size_of::<u32>()
				+ data_needed.max(result.data.capacity());
			if projected > memory_limit {
				bail!("durable inventory progress cache byte bound exceeded");
			}
			reserve(projected)?;
			if blocks_needed > result.blocks.capacity() {
				result
					.blocks
					.try_reserve_exact(blocks_needed - result.blocks.len())
					.context("cannot allocate bounded inventory name block index")?;
			}
			if data_needed > result.data.capacity() {
				// Bounded amortized growth; the original source-name allocation is
				// charged until its iterator and every owned string have dropped.
				let available = memory_limit.saturating_sub(projected - data_needed);
				let desired = data_needed.saturating_add(4096);
				let capacity = if desired <= available {
					desired
				} else {
					data_needed
				};
				reserve(projected - data_needed + capacity)?;
				result
					.data
					.try_reserve_exact(capacity - result.data.len())
					.context("cannot allocate bounded compact inventory names")?;
			}
			let actual = transient + result.retained_bytes();
			if actual > memory_limit {
				bail!("durable inventory progress cache byte bound exceeded");
			}
			reserve(actual)?;
			if block_add != 0 {
				result.blocks.push(
					result
						.data
						.len()
						.try_into()
						.context("inventory name offset overflow")?,
				);
			}
			result.data.extend_from_slice(&encoded);
			source_strings -= name.capacity();
			previous = name;
		}
		drop(input);
		drop(previous);
		drop(encoded);
		// Keep and charge the final capacity. Shrinking can allocate a second
		// payload while the first allocation is still live. No trim is needed.
		if result.retained_bytes() > memory_limit {
			bail!("durable inventory progress cache byte bound exceeded");
		}
		reserve(result.retained_bytes())?;
		Ok(result)
	}

	pub(super) fn len(&self) -> usize {
		self.count
	}

	pub(super) fn retained_bytes(&self) -> usize {
		2 * std::mem::size_of::<usize>()
			+ std::mem::size_of::<Self>()
			+ self.blocks.capacity() * std::mem::size_of::<u32>()
			+ self.data.capacity()
	}

	pub(super) fn reader(&self) -> NameReader<'_> {
		NameReader {
			names: self,
			next: 0,
			offset: 0,
			raw: Vec::new(),
		}
	}

	pub(super) fn find(&self, name: &str) -> Result<Option<usize>> {
		self.reader().find(name)
	}

	#[cfg(test)]
	pub(super) fn decoded(&self) -> Result<Vec<String>> {
		let mut reader = self.reader();
		(0..self.len())
			.map(|index| reader.get(index).map(str::to_owned))
			.collect()
	}
}

pub(super) struct NameReader<'a> {
	names: &'a Names,
	next: usize,
	offset: usize,
	raw: Vec<u8>,
}

impl NameReader<'_> {
	// Membership visits reuse this bounded scratch buffer across queries.
	// Each search still compares every original byte and resets at anchors.
	pub(super) fn find(&mut self, name: &str) -> Result<Option<usize>> {
		let (mut left, mut right) = (0, self.names.blocks.len());
		while left < right {
			let middle = left + (right - left) / 2;
			if self.get(middle * BLOCK)? <= name {
				left = middle + 1;
			} else {
				right = middle;
			}
		}
		if left == 0 {
			return Ok(None);
		}
		let begin = (left - 1) * BLOCK;
		for index in begin..(begin + BLOCK).min(self.names.count) {
			match self.get(index)?.cmp(name) {
				std::cmp::Ordering::Equal => return Ok(Some(index)),
				std::cmp::Ordering::Greater => return Ok(None),
				std::cmp::Ordering::Less => {}
			}
		}
		Ok(None)
	}

	pub(super) fn get(&mut self, index: usize) -> Result<&str> {
		if index >= self.names.count {
			bail!("inventory name index unavailable");
		}
		// Parallel readers often advance by a few positions within the same
		// block. Continue from the already decoded prefix instead of replaying
		// that entire block for each intervening reader. Backward requests and
		// jumps to another block still start at its independent anchor.
		if index < self.next || index / BLOCK != self.next / BLOCK {
			self.next = index / BLOCK * BLOCK;
			self.offset = *self
				.names
				.blocks
				.get(index / BLOCK)
				.context("inventory name block unavailable")? as usize;
			self.raw.clear();
		}
		while self.next <= index {
			if self.raw.ends_with(b".json") {
				self.raw.truncate(self.raw.len() - 5);
			}
			let kind = *self
				.names
				.data
				.get(self.offset)
				.context("inventory name header truncated")?;
			self.offset += 1;
			match kind {
				PATCH => {
					let mask = integer(&self.names.data, &mut self.offset)?;
					if self.raw.len() > 31 || mask == 0 || mask >> self.raw.len() != 0 {
						bail!("inventory name patch invalid");
					}
					let mut remaining = mask;
					packed(
						&self.names.data,
						&mut self.offset,
						mask.count_ones() as usize,
						|byte| {
							let at = remaining.trailing_zeros() as usize;
							self.raw[at] = byte;
							remaining &= remaining - 1;
						},
					)?;
				}
				RAW => {
					let prefix = integer(&self.names.data, &mut self.offset)?;
					let length = integer(&self.names.data, &mut self.offset)?;
					if prefix > self.raw.len() {
						bail!("inventory name prefix invalid");
					}
					let end = self
						.offset
						.checked_add(length)
						.context("inventory name length overflow")?;
					let suffix = self
						.names
						.data
						.get(self.offset..end)
						.context("inventory raw name truncated")?;
					self.raw.truncate(prefix);
					self.raw.extend_from_slice(suffix);
					self.offset = end;
				}
				prefix => {
					let length = *self
						.names
						.data
						.get(self.offset)
						.context("inventory name length truncated")?;
					self.offset += 1;
					if usize::from(prefix) > self.raw.len() {
						bail!("inventory name prefix invalid");
					}
					self.raw.truncate(usize::from(prefix));
					packed(
						&self.names.data,
						&mut self.offset,
						usize::from(length),
						|byte| self.raw.push(byte),
					)?;
				}
			}
			self.raw.extend_from_slice(b".json");
			self.next += 1;
		}
		std::str::from_utf8(&self.raw).context("inventory decoded name is not UTF-8")
	}
}

#[cfg(test)]
#[path = "jobs_inventory_names_tests.rs"]
mod tests;
