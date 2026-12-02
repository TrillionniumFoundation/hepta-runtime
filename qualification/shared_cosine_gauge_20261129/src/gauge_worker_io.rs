// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owned research output and durable per-operation charge records. Not a server admission boundary.
use hepta_shared_cosine_metric::metric::Result;
use hepta_shared_cosine_source_adapter::sha256;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>> {
	let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > limit as u64 {
		return Err("bounded regular input file required".into());
	}
	let input = File::open(path).map_err(|e| e.to_string())?;
	if !input.metadata().map_err(|e| e.to_string())?.is_file() {
		return Err("input changed type before read".into());
	}
	let mut bytes = Vec::new();
	input
		.take(limit as u64 + 1)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	if bytes.len() > limit {
		return Err("bounded input grew beyond its cap".into());
	}
	Ok(bytes)
}
pub fn sync_directory(path: &Path) -> Result<()> {
	File::open(path)
		.and_then(|f| f.sync_all())
		.map_err(|e| e.to_string())
}
fn new_file(path: &Path) -> Result<File> {
	let mut options = OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	options.open(path).map_err(|e| e.to_string())
}
pub fn publish(directory: &Path, name: &str, bytes: &[u8]) -> Result<String> {
	let mut file = new_file(&directory.join(name))?;
	file.write_all(bytes)
		.and_then(|_| file.sync_all())
		.map_err(|e| e.to_string())?;
	sync_directory(directory)?;
	Ok(sha256(bytes))
}
pub fn pretty(value: &Value) -> Result<Vec<u8>> {
	let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
	bytes.push(b'\n');
	Ok(bytes)
}
pub fn owned_directory(path: &Path) -> Result<()> {
	if !cfg!(unix) {
		return Err("research CLI requires Unix directory semantics".into());
	}
	let mut builder = fs::DirBuilder::new();
	#[cfg(unix)]
	{
		use std::os::unix::fs::DirBuilderExt;
		builder.mode(0o700);
	}
	builder.create(path).map_err(|e| e.to_string())?;
	if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
		sync_directory(parent)?;
	}
	sync_directory(path)
}

pub struct Journal {
	file: File,
	records: Vec<Value>,
	active: BTreeMap<usize, Value>,
	completed: BTreeMap<String, u64>,
	next_id: usize,
}
impl Journal {
	pub fn new(directory: &Path) -> Result<Self> {
		let file = new_file(&directory.join("COST.jsonl"))?;
		file.sync_all().map_err(|e| e.to_string())?;
		sync_directory(directory)?;
		Ok(Self {
			file,
			records: Vec::new(),
			active: BTreeMap::new(),
			completed: BTreeMap::new(),
			next_id: 0,
		})
	}
	fn append(&mut self, record: Value) -> Result<()> {
		if self.records.len() >= 64 {
			return Err("bounded operation ledger exceeded".into());
		}
		let mut bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
		bytes.push(b'\n');
		self.file
			.write_all(&bytes)
			.and_then(|_| self.file.sync_all())
			.map_err(|e| e.to_string())?;
		self.records.push(record);
		Ok(())
	}
	pub fn begin(&mut self, name: &str, upper: Value) -> Result<usize> {
		let _: BTreeMap<String, u64> =
			serde_json::from_value(upper.clone()).map_err(|e| e.to_string())?;
		let id = self.next_id;
		self.next_id += 1;
		self.append(
			json!({"event":"started","id":id,"operation":name,"charged_upper_bounds":upper,
			"unfinished_exact_consumption":"UNKNOWN"}),
		)?;
		self.active.insert(id, upper);
		Ok(id)
	}
	pub fn finish(&mut self, id: usize) -> Result<()> {
		let upper = self
			.active
			.get(&id)
			.ok_or("unknown operation completion")?
			.clone();
		let counts: BTreeMap<String, u64> =
			serde_json::from_value(upper.clone()).map_err(|e| e.to_string())?;
		self.append(json!({"event":"completed","id":id,"exact_cost":upper}))?;
		self.active.remove(&id);
		for (key, count) in counts {
			*self.completed.entry(key).or_default() += count;
		}
		Ok(())
	}
	pub fn fail(&mut self, id: usize, error: &str) -> Result<()> {
		if !self.active.contains_key(&id) {
			return Err("unknown failed operation".into());
		}
		self.append(json!({"event":"failed","id":id,"error":error,"exact_consumption":"UNKNOWN"}))
	}
	pub fn summary(&self) -> Value {
		let mut unresolved: BTreeMap<String, u64> = BTreeMap::new();
		for upper in self.active.values() {
			if let Some(values) = upper.as_object() {
				for (key, value) in values {
					if let Some(count) = value.as_u64() {
						*unresolved.entry(key.clone()).or_default() += count;
					}
				}
			}
		}
		json!({"completed":self.completed,"unresolved_upper":unresolved,
			"unresolved_operations":self.active.len(),"cost_ledger":self.records,
			"unresolved_upper_is_not_zero_consumption":true})
	}
}
pub fn phase<T>(
	journal: &mut Journal,
	name: &str,
	upper: Value,
	run: impl FnOnce() -> Result<T>,
) -> Result<T> {
	let id = journal.begin(name, upper)?;
	match run() {
		Ok(value) => {
			journal.finish(id)?;
			Ok(value)
		}
		Err(error) => {
			journal.fail(id, &error)?;
			Err(error)
		}
	}
}
