// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One operator-issued continuation, bound to the same closed namespace.
//! Consuming this independent inode precedes reservation and every business dispatch.
//! This protects retained permit identity, not rollback of all durable state together.
use super::*;
use std::collections::BTreeSet;
use std::os::unix::fs::{FileExt, PermissionsExt};

const MAX_PRIOR_ORIGINALS: usize = 64;
const RECORD_SUFFIXES: [&str; 5] = ["runtime", "intent", "dispatch", "running", "terminal"];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
	bytes: u64,
	sha256: String,
	physical_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
	schema: String,
	operator_plan_sha256: String,
	namespace: String,
	scope_sha256: String,
	journal_identity_sha256: String,
	records: BTreeMap<String, Member>,
	next: PreparedCall,
}
pub(super) struct ResumePermit {
	pin: controller::FilePin,
	file: File,
	physical: Physical,
	raw: Vec<u8>,
	body: Permit,
	history: BTreeMap<String, Held>,
	consumed: bool,
}
fn names(journal: &Journal) -> Result<BTreeSet<String>> {
	journal.check_identity()?;
	let mut names = BTreeSet::new();
	for item in std::fs::read_dir(&journal.root)? {
		let name = item?
			.file_name()
			.into_string()
			.map_err(|_| anyhow::anyhow!("non-UTF8 continuation member"))?;
		ensure!(
			names.insert(name) && names.len() <= 3 + 5 * (MAX_PRIOR_ORIGINALS + 1),
			"continuation namespace exceeds finite inventory"
		);
	}
	journal.check_identity()?;
	Ok(names)
}
impl ResumePermit {
	pub(super) fn load(
		journal: &Journal,
		namespace: &RuntimeNamespace,
		pin: &controller::FilePin,
		physical_sha256: &str,
		limits: &Limits<'_>,
	) -> Result<Self> {
		limits.check()?;
		ensure!(
			pin.path.is_absolute()
				&& pin.path.canonicalize()? == pin.path
				&& !pin.path.starts_with(&journal.root)
				&& (1..=MAX_RECORD as u64).contains(&pin.bytes)
				&& hex(&pin.sha256, 64)
				&& hex(physical_sha256, 64),
			"invalid independent continuation permit"
		);
		let file = OpenOptions::new()
			.read(true)
			.write(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
			.open(&pin.path)?;
		Journal::private_file(&file, journal.directory_identity.3)?;
		let physical = Physical::of(&file)?;
		ensure!(
			physical.size == pin.bytes && digest(&canonical(&physical)?) == physical_sha256,
			"continuation permit physical identity differs or was consumed"
		);
		file.try_lock()
			.context("continuation permit is already owned")?;
		let mut raw = vec![0; usize::try_from(pin.bytes)?];
		file.read_exact_at(&mut raw, 0)?;
		ensure!(
			digest(&raw) == pin.sha256,
			"continuation permit bytes differ"
		);
		let body: Permit = decode(&raw)?;
		let (owner, _) = namespace
			.owner
			.as_ref()
			.context("continuation original owner is absent")?;
		body.next.validate()?;
		ensure!(
			body.schema == "hepta.runtime.android-scalar-resume-one-call.v1"
				&& body.operator_plan_sha256 == namespace.session.operator_plan_sha256
				&& body.namespace == namespace.session.namespace
				&& body.scope_sha256 == owner.scope_sha256
				&& body.journal_identity_sha256 == digest(&canonical(&journal.directory_identity)?),
			"continuation permit does not bind original namespace, owner or root"
		);
		let member_names = names(journal)?;
		ensure!(
			member_names == body.records.keys().cloned().collect(),
			"continuation requires the complete pinned original inventory"
		);
		let mut history = BTreeMap::new();
		for (name, member) in &body.records {
			limits.check()?;
			ensure!(
				member.bytes <= MAX_RECORD as u64
					&& hex(&member.sha256, 64)
					&& hex(&member.physical_sha256, 64),
				"continuation member pin differs"
			);
			let held = Held::capture(journal, name)?;
			ensure!(
				held.raw.len() as u64 == member.bytes
					&& digest(&held.raw) == member.sha256
					&& digest(&canonical(&held.physical)?) == member.physical_sha256,
				"continuation original content or inode differs"
			);
			history.insert(name.clone(), held);
		}
		let mut keys = BTreeSet::new();
		for name in &member_names {
			if [".owner.lock", SESSION, OWNER].contains(&name.as_str()) {
				continue;
			}
			let (key, suffix) = name
				.rsplit_once('.')
				.context("unknown continuation member")?;
			ensure!(
				RECORD_SUFFIXES.contains(&suffix) && Journal::name(key, suffix)? == *name,
				"unknown continuation member"
			);
			keys.insert(key.to_owned());
		}
		ensure!(
			!keys.is_empty()
				&& keys.len() <= MAX_PRIOR_ORIGINALS
				&& !keys.contains(&body.next.call.request_key),
			"continuation must authorize a distinct new key after bounded closed originals"
		);
		let mut exact = BTreeSet::from([
			".owner.lock".to_owned(),
			SESSION.to_owned(),
			OWNER.to_owned(),
		]);
		for key in &keys {
			limits.check()?;
			for suffix in RECORD_SUFFIXES {
				exact.insert(Journal::name(key, suffix)?);
			}
			let reservation: Reservation = decode(
				&history
					.get(&Journal::name(key, "runtime")?)
					.context("continuation original reservation missing")?
					.raw,
			)?;
			let intent = journal
				.intent(key)?
				.context("continuation original intent is missing")?;
			ensure!(
				reservation.schema == "hepta.runtime.android-scalar-reservation.v1"
					&& reservation.namespace == body.namespace
					&& reservation.scope_sha256 == body.scope_sha256
					&& reservation.request_key == *key
					&& reservation.request_sha256 == intent.prepared.request_sha256
					&& intent.prepared.device == body.next.device
					&& intent.prepared.installation == body.next.installation,
				"continuation original reservation or selected installation differs"
			);
			for suffix in ["dispatch", "running"] {
				let name = Journal::name(key, suffix)?;
				let held = history
					.get(&name)
					.context("continuation original acknowledgement missing")?;
				let original: OriginalIdentity = decode(&held.raw)?;
				ensure!(
					original == intent.original,
					"continuation original acknowledgement differs"
				);
			}
			let terminal_name = Journal::name(key, "terminal")?;
			let terminal: TerminalEvidence = decode(
				&history
					.get(&terminal_name)
					.context("continuation original terminal is missing")?
					.raw,
			)?;
			terminal.validate(&intent.original)?;
			ensure!(
				terminal.returncode == 0 && !terminal.timed_out && !terminal.cancelled,
				"continuation requires successful collected originals; failure remains evidence"
			);
		}
		ensure!(
			member_names == exact,
			"continuation has orphan or missing original members"
		);
		let value = Self {
			pin: pin.clone(),
			file,
			physical,
			raw,
			body,
			history,
			consumed: false,
		};
		value.recheck(journal)?;
		limits.check()?;
		Ok(value)
	}
	pub(super) fn reservations(&self) -> BTreeMap<String, Held> {
		self.history
			.iter()
			.filter(|(name, _)| name.ends_with(".runtime"))
			.map(|(name, held)| {
				(
					name.clone(),
					Held {
						raw: held.raw.clone(),
						physical: held.physical.clone(),
					},
				)
			})
			.collect()
	}
	fn check_permit(&self) -> Result<()> {
		ensure!(
			self.pin.path.canonicalize()? == self.pin.path,
			"continuation permit alias changed"
		);
		let named = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
			.open(&self.pin.path)?;
		let mut raw = vec![0; self.raw.len()];
		self.file.read_exact_at(&mut raw, 0)?;
		ensure!(
			raw == self.raw
				&& Physical::of(&self.file)? == self.physical
				&& Physical::of(&named)? == self.physical,
			"continuation permit changed or was rebound"
		);
		Ok(())
	}
	pub(super) fn authorize(
		&mut self,
		journal: &Journal,
		scope: &str,
		call: &PreparedCall,
		limits: &Limits<'_>,
	) -> Result<()> {
		limits.check()?;
		ensure!(
			!self.consumed,
			"continuation permit is spent; no automatic retry"
		);
		call.validate()?;
		ensure!(
			scope == self.body.scope_sha256 && call == &self.body.next,
			"continuation does not authorize this exact prepared call"
		);
		self.recheck(journal)?;
		limits.check()?;
		// This controller cannot retry even if chmod/fsync fails. No reservation or
		// dispatch has occurred. Only a persisted inode change establishes restart refusal;
		// failure before that change is not claimed to be a durable consumption record.
		self.consumed = true;
		self.file
			.set_permissions(std::fs::Permissions::from_mode(0o400))?;
		self.file.sync_all()?;
		let consumed = Physical::of(&self.file)?;
		ensure!(
			consumed.mode & 0o7777 == 0o400
				&& consumed.dev == self.physical.dev
				&& consumed.ino == self.physical.ino
				&& consumed.links == 1
				&& consumed.uid == self.physical.uid
				&& consumed.gid == self.physical.gid
				&& consumed.size == self.physical.size
				&& consumed.mtime == self.physical.mtime
				&& consumed.mtime_ns == self.physical.mtime_ns
				&& (consumed.ctime, consumed.ctime_ns)
					!= (self.physical.ctime, self.physical.ctime_ns)
				&& consumed != self.physical,
			"continuation consumption did not durably change its inode"
		);
		self.physical = consumed;
		self.check_permit()?;
		limits.check()
	}
	pub(super) fn recheck(&self, journal: &Journal) -> Result<()> {
		self.check_permit()?;
		ensure!(
			digest(&canonical(&journal.directory_identity)?) == self.body.journal_identity_sha256,
			"continuation root identity changed"
		);
		let actual = names(journal)?;
		let mut allowed: BTreeSet<String> = self.history.keys().cloned().collect();
		if self.consumed {
			for suffix in RECORD_SUFFIXES {
				allowed.insert(Journal::name(&self.body.next.call.request_key, suffix)?);
			}
		}
		ensure!(
			actual.is_subset(&allowed) && self.history.keys().all(|name| actual.contains(name)),
			"continuation inventory lost an original or gained an unbound member"
		);
		for (name, held) in &self.history {
			held.check(journal, name)?;
		}
		self.check_permit()
	}
}
#[cfg(test)]
#[path = "android_scalar_runtime_resume_tests.rs"]
mod tests;
