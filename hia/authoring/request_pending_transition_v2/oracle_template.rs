// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Typed fixture adapters around unchanged production PendingView policy bodies.
//!
//! String fields retain every UTF-8 byte. Key fixtures separately retain the
//! complete request string, including lengths omitted by native admission.
//! Actual JSON decode order is exercised by the real redb consumer tests.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

#[derive(Debug)]
struct Error { status: u64, message: &'static str }
type Result<T> = std::result::Result<T, Error>;
type Id = [u8; 32];
impl Error {
	fn literal(message: &'static str) -> Self {
		let status = match message {
			"archive pending identity changed" => 1,
			"archive index count overflow" => 4,
			"invalid archive index identity" => 5,
			"invalid identity" => 6,
			"invalid archive index tool" => 7,
			_ => panic!("unmapped original policy diagnostic: {message}"),
		};
		Self { status, message }
	}
}
macro_rules! bail { ($message:literal) => { return Err(Error::literal($message)) }; }
macro_rules! anyhow { ($message:literal) => { Error::literal($message) }; }
enum OriginalRecordConflict { Identity, Terminal }
impl From<OriginalRecordConflict> for Error {
	fn from(value: OriginalRecordConflict) -> Self {
		match value {
			OriginalRecordConflict::Identity => Self { status: 2, message: "OriginalRecordConflict::Identity" },
			OriginalRecordConflict::Terminal => Self { status: 3, message: "OriginalRecordConflict::Terminal" },
		}
	}
}

/* ORIGINAL_TYPED_FIELDS_WITHOUT_SERDE */

/* ORIGINAL_ID */

/* ORIGINAL_VALID_TOOL */

/* ORIGINAL_KEY_FUNCTIONS */

fn word(raw: &[u8], at: usize) -> u64 {
	u64::from_le_bytes(raw[at..at + 8].try_into().unwrap())
}
fn put(raw: &mut [u8], at: usize, value: u64) {
	raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
fn string(raw: &[u8], at: usize) -> String {
	let start = usize::try_from(word(raw, at)).unwrap();
	let size = usize::try_from(word(raw, at + 8)).unwrap();
	String::from_utf8(raw[start..start.checked_add(size).unwrap()].to_vec()).unwrap()
}
fn decode_record(raw: &[u8], base: usize) -> Entry {
	Entry {
		record: Record {
			request_id: string(raw, base),
			owner: string(raw, base + 16),
			tool_name: string(raw, base + 32),
			state: match word(raw, base + 48) {
				0 => DurableState::Unknown,
				1 => DurableState::Completed,
				2 => DurableState::Failed,
				_ => panic!("typed state transport"),
			},
			accepted_unix_ms: u128::from(word(raw, base + 56))
				| (u128::from(word(raw, base + 64)) << 64),
			elapsed_ms: match word(raw, base + 72) {
				0 => { assert_eq!(word(raw, base + 80), 0); None }
				1 => Some(word(raw, base + 80)),
				_ => panic!("typed optional elapsed transport"),
			},
		},
		stamp: FileStamp {
			device: word(raw, base + 88), inode: word(raw, base + 96),
			mode: u32::try_from(word(raw, base + 104)).unwrap(),
			uid: u32::try_from(word(raw, base + 112)).unwrap(),
			links: word(raw, base + 120), length: word(raw, base + 128),
			modified: (word(raw, base + 136) as i64, word(raw, base + 144) as i64),
			changed: (word(raw, base + 152) as i64, word(raw, base + 160) as i64),
		},
	}
}
mod codec {
	use super::*;
	pub(super) fn decode(raw: &[u8]) -> Result<Entry> { Ok(decode_record(raw, 232)) }
}
struct Row<'a>(&'a [u8]);
impl Row<'_> { fn value(&self) -> &[u8] { self.0 } }
struct Rows<'a>(Option<&'a [u8]>);
impl Rows<'_> {
	fn get(&self, _key: &[u8]) -> Result<Option<Row<'_>>> { Ok(self.0.map(Row)) }
}
#[derive(Default)]
struct PendingView { entries: BTreeMap<Id, Entry>, delta: BTreeMap<Vec<u8>, i64> }
impl PendingView {
/* ORIGINAL_CHANGED_COUNT */
}

fn reply(status: u64, action: u64, value: u64) -> [u8; 176] {
	let mut output = [0; 176];
	output[..8].copy_from_slice(b"HAPDR002");
	put(&mut output, 8, status);
	put(&mut output, 16, action);
	put(&mut output, 56, value);
	output
}
fn admit_key(raw: &[u8]) -> Result<[u8; 176]> {
	assert_eq!(&raw[..8], b"HAPKO002");
	assert_eq!(word(raw, 8), 2);
	assert_eq!(word(raw, 24), 0);
	let original = std::str::from_utf8(&raw[64..]).unwrap();
	assert_eq!(word(raw, 16), u64::try_from(original.len()).unwrap());
	let key: Id = raw[32..64].try_into().unwrap();
	if key != id(original)? { bail!("archive pending identity changed"); }
	Ok(reply(0, 5, 0))
}
fn transition(raw: &[u8]) -> Result<[u8; 176]> {
	assert_eq!(&raw[..8], b"HAPD0002");
	assert_eq!(word(raw, 8), 2);
	assert_eq!(word(raw, 24), u64::try_from(raw.len()).unwrap());
	let old_present = match word(raw, 16) { 0 => false, 1 => true, _ => panic!("typed old-row presence") };
	let entry = decode_record(raw, 64);
	let rows = Rows(old_present.then_some(raw));
	let key: Id = raw[32..64].try_into().unwrap();
	let pending = BTreeMap::from([(key, entry.clone())]);
	let mut view = PendingView::default();
	for (key, entry) in &pending {
/* ORIGINAL_TRANSITION */
	}
	if view.entries.is_empty() {
		assert!(old_present);
		let old = decode_record(raw, 232);
		let action = if old.record == entry.record && old.stamp == entry.stamp { 0 } else { 1 };
		// Original early retention does not parse owner or validate tool_name.
		return Ok(reply(0, action, 0));
	}
	let mut output = reply(0, if old_present { 3 } else { 2 }, 0);
	let owner = id(&entry.record.owner)?;
	output[64..96].copy_from_slice(&owner);
	let tool = entry.record.tool_name.as_bytes();
	put(&mut output, 96, u64::try_from(tool.len()).unwrap());
	output[104..104 + tool.len()].copy_from_slice(tool);
	let mut mask = 0;
	for state in 0..3 {
		let mut key = owner.to_vec();
		key.extend_from_slice(&[b's', state as u8]);
		if let Some(change) = view.delta.get(&key) {
			put(&mut output, 24 + state * 8, *change as u64);
			mask |= 1 << state;
		}
	}
	if let Some(change) = view.delta.get(&tool_key(&entry.record)?) {
		put(&mut output, 48, *change as u64);
		mask |= 8;
	}
	assert_eq!(view.delta.len(), (mask as u64).count_ones() as usize);
	put(&mut output, 168, mask);
	Ok(output)
}
fn execute(raw: &[u8]) -> Result<[u8; 176]> {
	match &raw[..8] {
		b"HAPKO002" => admit_key(raw),
		b"HAPD0002" => transition(raw),
		b"HAPC0002" => {
			assert_eq!(raw.len(), 32);
			assert_eq!(word(raw, 8), 2);
			PendingView::changed_count(word(raw, 16), word(raw, 24) as i64)
				.map(|value| reply(0, 4, value))
		},
		_ => panic!("typed oracle fixture transport"),
	}
}
fn main() {
	let mut input = Vec::new();
	io::stdin().read_to_end(&mut input).unwrap();
	let mut output = io::stdout().lock();
	let mut diagnostics = io::stderr().lock();
	let mut at = 0;
	let mut case = 0;
	while at < input.len() {
		let size = usize::try_from(word(&input, at)).unwrap();
		at += 8;
		let end = at.checked_add(size).unwrap();
		let response = match execute(&input[at..end]) {
			Ok(response) => response,
			Err(error) => {
				writeln!(diagnostics, "{case}\t{}\t{}", error.status, error.message).unwrap();
				reply(error.status, 0, 0)
			},
		};
		output.write_all(&response).unwrap();
		at = end;
		case += 1;
	}
	assert_eq!(at, input.len());
	output.flush().unwrap();
	diagnostics.flush().unwrap();
}
