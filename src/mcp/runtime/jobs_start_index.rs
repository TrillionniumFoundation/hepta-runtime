// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact start bindings for the exclusively owned macOS controller registry.
use super::*;

type ReceiptDigest = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
struct Binding {
	id: String,
	digest: ReceiptDigest,
}

struct StartIndex {
	dir: PathBuf,
	epoch: RegistryEpoch,
	bindings: HashMap<String, HashMap<String, Option<Binding>>>,
}

static INDEX: OnceLock<RwLock<Option<StartIndex>>> = OnceLock::new();

impl StartIndex {
	fn build(dir: PathBuf) -> Result<Self> {
		let epoch = registry_epoch(&dir)?;
		let mut index = Self {
			dir,
			epoch,
			bindings: HashMap::new(),
		};
		let mut bytes = Vec::new();
		for entry in std::fs::read_dir(&index.dir)? {
			let path = entry?.path();
			if path.extension().and_then(|suffix| suffix.to_str()) != Some("json") {
				continue;
			}
			let id = path
				.file_stem()
				.and_then(|stem| stem.to_str())
				.filter(|stem| valid_name(stem))
				.context("invalid durable job record name")?;
			let binding = with_record_read_buffer(&mut bytes, |bytes| {
				let record = read_record_at_into(&path, id, bytes)?;
				Ok((record, Sha256::digest(bytes).into()))
			})?;
			index.remember(&binding.0, binding.1);
		}
		index.verify_epoch()?;
		Ok(index)
	}

	fn remember(&mut self, record: &JobRecord, digest: ReceiptDigest) {
		let Some(key) = &record.idempotency_key else {
			return;
		};
		let entries = self.bindings.entry(record.host.clone()).or_default();
		use std::collections::hash_map::Entry;
		match entries.entry(key.clone()) {
			Entry::Vacant(entry) => {
				entry.insert(Some(Binding {
					id: record.id.clone(),
					digest,
				}));
			}
			Entry::Occupied(mut entry) => match entry.get_mut() {
				Some(binding) if binding.id == record.id => binding.digest = digest,
				binding => *binding = None,
			},
		}
	}

	fn verify_epoch(&self) -> Result<()> {
		if registry_epoch(&self.dir)? != self.epoch {
			bail!("job registry changed outside the controller; no new job may launch");
		}
		Ok(())
	}

	fn lookup(&self, host: &str, key: &str) -> Result<Option<JobRecord>> {
		self.verify_epoch()?;
		let Some(binding) = self.bindings.get(host).and_then(|keys| keys.get(key)) else {
			return Ok(None);
		};
		let binding = binding
			.as_ref()
			.context("duplicate original idempotency binding; reconcile before reuse")?;
		let path = self.dir.join(format!("{}.json", binding.id));
		let mut bytes = Vec::new();
		let record = read_record_at_into(&path, &binding.id, &mut bytes)?;
		let actual: ReceiptDigest = Sha256::digest(&bytes).into();
		if actual != binding.digest
			|| record.host != host
			|| record.idempotency_key.as_deref() != Some(key)
		{
			bail!("previous idempotency binding changed; no new launch");
		}
		self.verify_epoch()?;
		Ok(Some(record))
	}

	fn publish(&mut self, record: &JobRecord) -> Result<()> {
		self.verify_epoch()?;
		if !valid_name(&record.id) {
			bail!("invalid durable job ID");
		}
		let path = self.dir.join(format!("{}.json", record.id));
		let bytes = serde_json::to_vec_pretty(record)?;
		save_record_bytes(&path, &bytes)?;
		let epoch = registry_epoch(&self.dir)?;
		if !same_registry_root(&self.epoch, &epoch) {
			bail!("job registry root changed during publication; no new launch");
		}
		self.epoch = epoch;
		self.remember(record, Sha256::digest(&bytes).into());
		Ok(())
	}
}

pub(in crate::mcp::runtime) fn initialize() {
	// init_runtime already holds both controller ownership locks. Only this
	// boot path enumerates legacy receipts; a request never rebuilds the index.
	let started = std::time::Instant::now();
	let result = jobs_dir().and_then(StartIndex::build);
	let _ = match &result {
		Ok(index) => writeln!(
			std::io::stderr().lock(),
			"job start index ready: {} keys in {:.3}s",
			index.bindings.values().map(HashMap::len).sum::<usize>(),
			started.elapsed().as_secs_f64()
		),
		Err(error) => writeln!(
			std::io::stderr().lock(),
			"job start index unavailable; no job launches: {error:#}"
		),
	};
	let _ = INDEX.set(RwLock::new(result.ok()));
}

fn index() -> Result<&'static RwLock<Option<StartIndex>>> {
	INDEX.get().context("job start index not initialized")
}

pub(super) fn lookup(host: &str, key: &str) -> Result<Option<JobRecord>> {
	let index = index()?
		.read()
		.map_err(|_| anyhow::anyhow!("job start index read lock unavailable"))?;
	index
		.as_ref()
		.context("job start index unavailable; no new launch")?
		.lookup(host, key)
}

pub(super) fn publish(record: &JobRecord) -> Result<()> {
	let diagnostic = trace::Span::new(trace::Stage::RecordWrite);
	let mut slot = index()?
		.write()
		.map_err(|_| anyhow::anyhow!("job start index write lock unavailable"))?;
	let active = slot
		.as_mut()
		.context("job start index unavailable; no new launch")?;
	let result = active.publish(record);
	if result.is_err() && active.verify_epoch().is_err() {
		// A rename may succeed before directory sync/probing fails. Never
		// serve a false miss after partial publication. Rebuild only at boot.
		*slot = None;
	}
	diagnostic.finish(result.is_ok());
	result
}
