// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independently pinned declarations for the explicit native Read source domain.
//! A declaration describes sources; it does not confer execution qualification.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::{
	canonical_lf, digest, git, pin, Component, Digest, GitSource, NativeReadProfileKind,
	NativeReadSubjectV2, SourceBinding,
};
use crate::mcp::hia_contract::sha256;

pub(crate) const MAX_DOMAIN_BYTES: usize = 65536;
pub(crate) const DECLARED_SELECTION_KIND: &str = "operator-pinned-native-read-declared-v2";
const SCHEMA: &str = "hepta.hia.native-read-evidence-domain.v1";
const PROFILE: &str = "native-read-word-declared-source-domain-v1";
const PREFIX: &str = "experiments/hia_native_worker_read_declared_v1/";
const REPORT_CONTRACTS: [(&str, &str); 3] = [
	(
		"hepta.hia.declared-word-read-set-install-development.v1",
		"declared-native-word-read-set-install-development-v1",
	),
	(
		"hepta.hia.declared-native-word-read-capsule.v1",
		"declared-native-word-read-capsule-development-v1",
	),
	(
		"hepta.hia.declared-word-read-worker-development.v1",
		"declared-native-word-read-worker-development-v1",
	),
];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeclaredReportSource {
	pub schema: String,
	pub profile: String,
	pub producer: GitSource,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeclaredReports {
	pub installation: DeclaredReportSource,
	pub capsule: DeclaredReportSource,
	pub ordinary_read: DeclaredReportSource,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeclaredEvidenceDomain {
	pub schema: String,
	pub profile: String,
	pub source_prefix: String,
	pub source_files: u64,
	pub source: SourceBinding,
	pub evidence: DeclaredReports,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmbeddedEvidenceDomain {
	pub bytes: u64,
	pub sha256: String,
	pub declaration: DeclaredEvidenceDomain,
}

/// Constructible only after comparison with an independently supplied pin.
pub(crate) struct AdmittedEvidenceDomain {
	embedded: EmbeddedEvidenceDomain,
}

impl AdmittedEvidenceDomain {
	pub(crate) fn parse(raw: &str, expected: &str) -> Result<Self> {
		pin(expected)?;
		if raw.is_empty() || raw.len() > MAX_DOMAIN_BYTES || sha256(raw.as_bytes()) != expected {
			bail!("native Read declaration differs from its independent operator pin");
		}
		let value: DeclaredEvidenceDomain =
			serde_json::from_str(raw).context("invalid closed native Read source declaration")?;
		if canonical_lf(&value)? != raw.as_bytes()
			|| value.schema != SCHEMA
			|| value.profile != PROFILE
			|| value.source_prefix != PREFIX
			|| !(1..=100000).contains(&value.source_files)
		{
			bail!("native Read declaration format, source prefix or finite count differs");
		}
		git(&value.source.core)?;
		digest(&value.source.core_snapshot, 8 << 20)?;
		digest(&value.source.retained_b3, 1 << 20)?;
		digest(&value.source.catalog, 1 << 20)?;
		if value
			.source
			.source_profiles
			.keys()
			.copied()
			.collect::<Vec<_>>()
			!= [
				Component::Artifact,
				Component::Business,
				Component::Carrier,
				Component::Launcher,
				Component::Request,
				Component::Store,
			] {
			bail!("native Read declaration source producer closure differs");
		}
		for source in value.source.source_profiles.values() {
			git(source)?;
		}
		for (row, (schema, profile)) in [
			&value.evidence.installation,
			&value.evidence.capsule,
			&value.evidence.ordinary_read,
		]
		.into_iter()
		.zip(REPORT_CONTRACTS)
		{
			if row.schema != schema || row.profile != profile {
				bail!("native Read declaration report family differs");
			}
			git(&row.producer)?;
		}
		Ok(Self {
			embedded: EmbeddedEvidenceDomain {
				bytes: raw.len() as u64,
				sha256: expected.to_owned(),
				declaration: value,
			},
		})
	}

	#[cfg(test)]
	pub(super) fn catalog_for_format_control(&self) -> &str {
		&self.embedded.declaration.source.catalog.sha256
	}

	pub(crate) fn digest(&self) -> Digest {
		Digest {
			bytes: self.embedded.bytes,
			sha256: self.embedded.sha256.clone(),
		}
	}

	pub(crate) fn validate_subject(&self, subject: &NativeReadSubjectV2) -> Result<()> {
		if subject.profile != NativeReadProfileKind::WordDeclaredOperatorSnapshotV2
			|| subject.selection_kind != DECLARED_SELECTION_KIND
			|| subject.evidence_domain.as_ref() != Some(&self.embedded)
			|| subject.source != self.embedded.declaration.source
		{
			bail!("native Read subject differs from the independent declared source domain");
		}
		for (actual, expected) in [
			(
				&subject.evidence.installation,
				&self.embedded.declaration.evidence.installation,
			),
			(
				&subject.evidence.capsule,
				&self.embedded.declaration.evidence.capsule,
			),
			(
				&subject.evidence.ordinary_read,
				&self.embedded.declaration.evidence.ordinary_read,
			),
		] {
			if actual.schema != expected.schema || actual.producer != expected.producer {
				bail!("native Read evidence differs from its independently declared producer");
			}
		}
		Ok(())
	}
}

impl EmbeddedEvidenceDomain {
	/// The expected pin is supplied by the original operator profile, never here.
	pub(crate) fn admit(&self, expected: &str) -> Result<AdmittedEvidenceDomain> {
		let raw = canonical_lf(&self.declaration)?;
		let admitted = AdmittedEvidenceDomain::parse(std::str::from_utf8(&raw)?, expected)?;
		if self != &admitted.embedded {
			bail!("native Read embedded declaration does not preserve its original bytes");
		}
		Ok(admitted)
	}
}
