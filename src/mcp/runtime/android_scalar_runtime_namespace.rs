// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Runtime-only ownership and one-shot reservations above the original Journal.
//! Fresh restart and ObserveOnly remain unable to dispatch business.
//! ResumeOneCall additionally requires a separate operator-bound, one-use permit.
use super::*;
use std::collections::BTreeMap;
#[path = "android_scalar_runtime_resume.rs"]
mod resume;
use resume::ResumePermit;

const SESSION: &str = ".runtime-session";
const OWNER: &str = ".runtime-owner";
const MAX_RESERVATIONS: usize = 1024;
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
	Fresh,
	ObserveOnly,
	ResumeOneCall,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
	schema: String,
	operator_plan_sha256: String,
	namespace: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
	schema: String,
	namespace: String,
	scope_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reservation {
	schema: String,
	namespace: String,
	scope_sha256: String,
	request_key: String,
	request_sha256: String,
}
struct Held {
	raw: Vec<u8>,
	physical: Physical,
}
impl Held {
	fn capture(journal: &Journal, name: &str) -> Result<Self> {
		let first = Journal::open_at(&journal.directory, name, libc::O_RDONLY, 0)?
			.context("Runtime namespace member is missing")?;
		Journal::private_file(&first, journal.directory_identity.3)?;
		let physical = Physical::of(&first)?;
		let raw = journal
			.read_member(name)?
			.context("Runtime namespace member disappeared")?;
		let held = Self { raw, physical };
		held.check(journal, name)?;
		Ok(held)
	}
	fn check(&self, journal: &Journal, name: &str) -> Result<()> {
		let named = Journal::open_at(&journal.directory, name, libc::O_RDONLY, 0)?
			.context("Runtime namespace member disappeared")?;
		ensure!(
			Physical::of(&named)? == self.physical,
			"Runtime namespace member was rebound"
		);
		ensure!(
			journal.read_member(name)?.as_deref() == Some(self.raw.as_slice()),
			"Runtime namespace member bytes changed"
		);
		ensure!(
			Physical::of(&named)? == self.physical,
			"Runtime namespace member changed"
		);
		Ok(())
	}
}
pub(super) struct RuntimeNamespace {
	mode: RuntimeMode,
	session: Session,
	session_held: Held,
	owner: Option<(Owner, Held)>,
	reservations: BTreeMap<String, Held>,
	resume: Option<Box<ResumePermit>>,
}
impl RuntimeNamespace {
	pub(super) fn open(
		journal: &Journal,
		pin: &controller::FilePin,
		mode: RuntimeMode,
	) -> Result<Self> {
		journal.check_identity()?;
		ensure!(
			mode != RuntimeMode::ResumeOneCall,
			"explicit continuation permit is required"
		);
		if mode == RuntimeMode::Fresh {
			// Starting a new Runtime is never permission to resume business dispatch.
			for entry in std::fs::read_dir(&journal.root)? {
				ensure!(entry?.file_name() == ".owner.lock",
					"fresh Runtime namespace contains existing evidence; observation-only recovery required");
			}
			journal.check_identity()?;
			let session = Session {
				schema: "hepta.runtime.android-scalar-session.v1".to_owned(),
				operator_plan_sha256: pin.sha256.clone(),
				namespace: random_hex()?,
			};
			journal.publish_new(SESSION, &canonical(&session)?)?;
		}
		let session_held = Held::capture(journal, SESSION)?;
		let session: Session = decode(&session_held.raw)?;
		ensure!(
			session.schema == "hepta.runtime.android-scalar-session.v1"
				&& session.operator_plan_sha256 == pin.sha256
				&& hex(&session.namespace, 32),
			"Runtime namespace does not bind this operator plan"
		);
		let owner = if mode == RuntimeMode::ObserveOnly {
			let held = Held::capture(journal, OWNER)?;
			let owner: Owner = decode(&held.raw)?;
			ensure!(
				owner.schema == "hepta.runtime.android-scalar-owner.v1"
					&& owner.namespace == session.namespace
					&& hex(&owner.scope_sha256, 64),
				"Runtime original owner binding differs"
			);
			Some((owner, held))
		} else {
			None
		};
		Ok(Self {
			mode,
			session,
			session_held,
			owner,
			reservations: BTreeMap::new(),
			resume: None,
		})
	}
	pub(super) fn open_resume(
		journal: &Journal,
		plan: &controller::FilePin,
		permit: &controller::FilePin,
		physical_sha256: &str,
		limits: &Limits<'_>,
	) -> Result<Self> {
		let mut value = Self::open(journal, plan, RuntimeMode::ObserveOnly)?;
		let admitted = ResumePermit::load(journal, &value, permit, physical_sha256, limits)?;
		value.reservations = admitted.reservations();
		value.resume = Some(Box::new(admitted));
		value.mode = RuntimeMode::ResumeOneCall;
		value.recheck(journal)?;
		limits.check()?;
		Ok(value)
	}
	pub(super) fn reserve_selected(
		&mut self,
		journal: &Journal,
		scope: &str,
		call: &PreparedCall,
		limits: &Limits<'_>,
	) -> Result<()> {
		if self.mode != RuntimeMode::ResumeOneCall {
			return self.reserve(journal, scope, call);
		}
		self.bind_owner(journal, scope)?;
		call.validate()?;
		let name = Journal::name(&call.call.request_key, "runtime")?;
		ensure!(
			!self.reservations.contains_key(&name)
				&& self.reservations.len() < MAX_RESERVATIONS
				&& journal.read_member(&name)?.is_none(),
			"continuation key already exists or namespace is full"
		);
		self.resume
			.as_mut()
			.context("continuation permit is missing")?
			.authorize(journal, scope, call, limits)?;
		// The permit is durably spent before this independent reservation.
		// Failure at this point preserves both facts and cannot grant a retry.
		limits.check()?;
		self.publish_reservation(journal, scope, call)
	}
	pub(super) fn bind_owner(&mut self, journal: &Journal, scope: &str) -> Result<()> {
		ensure!(
			hex(scope, 64),
			"Runtime authenticated/session scope is unavailable"
		);
		self.session_held.check(journal, SESSION)?;
		if let Some((owner, held)) = &self.owner {
			held.check(journal, OWNER)?;
			ensure!(
				owner.scope_sha256 == scope,
				"Runtime namespace belongs to another scope"
			);
		} else {
			ensure!(self.mode == RuntimeMode::Fresh, "recovery owner is missing");
			let owner = Owner {
				schema: "hepta.runtime.android-scalar-owner.v1".to_owned(),
				namespace: self.session.namespace.clone(),
				scope_sha256: scope.to_owned(),
			};
			journal.publish_new(OWNER, &canonical(&owner)?)?;
			self.owner = Some((owner, Held::capture(journal, OWNER)?));
		}
		Ok(())
	}
	pub(super) fn reserve(
		&mut self,
		journal: &Journal,
		scope: &str,
		call: &PreparedCall,
	) -> Result<()> {
		ensure!(
			self.mode == RuntimeMode::Fresh,
			"recovery controller cannot dispatch business"
		);
		self.publish_reservation(journal, scope, call)
	}
	fn publish_reservation(
		&mut self,
		journal: &Journal,
		scope: &str,
		call: &PreparedCall,
	) -> Result<()> {
		self.bind_owner(journal, scope)?;
		call.validate()?;
		let name = Journal::name(&call.call.request_key, "runtime")?;
		ensure!(
			!self.reservations.contains_key(&name),
			"Runtime request already reserved; observe original only"
		);
		ensure!(
			self.reservations.len() < MAX_RESERVATIONS,
			"finite Runtime namespace capacity reached"
		);
		// A disk reservation is independent of the original intent/dispatch files.
		// Full original-record loss cannot turn this reserved key into another call.
		ensure!(
			journal.read_member(&name)?.is_none(),
			"existing Runtime reservation; no new dispatch"
		);
		let reservation = Reservation {
			schema: "hepta.runtime.android-scalar-reservation.v1".to_owned(),
			namespace: self.session.namespace.clone(),
			scope_sha256: scope.to_owned(),
			request_key: call.call.request_key.clone(),
			request_sha256: call.request_sha256.clone(),
		};
		journal.publish_new(&name, &canonical(&reservation)?)?;
		self.reservations
			.insert(name.clone(), Held::capture(journal, &name)?);
		self.reservations[&name].check(journal, &name)?;
		Ok(())
	}
	pub(super) fn observe(
		&mut self,
		journal: &Journal,
		scope: &str,
		original: &OriginalIdentity,
	) -> Result<()> {
		self.bind_owner(journal, scope)?;
		let name = Journal::name(&original.request_key, "runtime")?;
		if !self.reservations.contains_key(&name) {
			ensure!(
				self.reservations.len() < MAX_RESERVATIONS,
				"finite Runtime recovery capacity reached"
			);
			ensure!(
				self.mode != RuntimeMode::Fresh,
				"no original reservation in this live namespace"
			);
			self.reservations
				.insert(name.clone(), Held::capture(journal, &name)?);
		}
		let held = &self.reservations[&name];
		held.check(journal, &name)?;
		let reservation: Reservation = decode(&held.raw)?;
		ensure!(
			reservation.schema == "hepta.runtime.android-scalar-reservation.v1"
				&& reservation.namespace == self.session.namespace
				&& reservation.scope_sha256 == scope
				&& reservation.request_key == original.request_key
				&& reservation.request_sha256 == original.request_sha256,
			"Runtime reservation does not bind this original"
		);
		// The original Journal checks nonce/job/device/hash before any ADB read.
		journal.original(original)?;
		Ok(())
	}
	pub(super) fn recheck(&self, journal: &Journal) -> Result<()> {
		self.session_held.check(journal, SESSION)?;
		if let Some((_, held)) = &self.owner {
			held.check(journal, OWNER)?;
		}
		if let Some(permit) = &self.resume {
			permit.recheck(journal)?;
		}
		for (name, held) in &self.reservations {
			held.check(journal, name)?;
		}
		Ok(())
	}
}
#[cfg(test)]
#[path = "android_scalar_runtime_namespace_tests.rs"]
mod tests;
