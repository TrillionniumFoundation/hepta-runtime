// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Test-only process worker. Its verifier admits a frozen mechanism-test tuple;
//! it is not a scientific quality evaluator or an authority usable in production.

use hepta_weight_owner_validation::*;
use std::{env, fs, io, path::PathBuf, thread, time::Duration};

struct FixtureAuthority {
	binding: EvaluationBinding,
}
impl WeightEvaluationAuthority for FixtureAuthority {
	fn verify(&self, binding: &EvaluationBinding, receipt: &[u8]) -> Result<EvaluationVerdict> {
		if binding != &self.binding || receipt != b"MECHANISM_TEST_ONLY" {
			return Err(io::Error::other("fixture tuple mismatch"));
		}
		Ok(EvaluationVerdict {
			decision: EvaluationDecision::Accept,
			verified_evidence_digest: sha256(receipt),
		})
	}
}

struct Pause {
	phase: String,
	marker: PathBuf,
}
impl PublicationObserver for Pause {
	fn persisted(&self, phase: PublicationPhase) -> Result<()> {
		if self.phase == format!("{phase:?}") {
			fs::write(&self.marker, format!("{phase:?}"))?;
			loop {
				thread::sleep(Duration::from_millis(100));
			}
		}
		Ok(())
	}
}

fn main() -> Result<()> {
	let args: Vec<_> = env::args().collect();
	if args.len() != 5 {
		return Err(io::Error::other(
			"owner-probe ROOT BINDING_JSON PHASE MARKER",
		));
	}
	let owner = IsolatedWeightOwner::open(&PathBuf::from(&args[1]))?;
	let binding: EvaluationBinding =
		serde_json::from_slice(&fs::read(&args[2])?).map_err(io::Error::other)?;
	let observer = Pause {
		phase: args[3].clone(),
		marker: PathBuf::from(&args[4]),
	};
	let authority = FixtureAuthority {
		binding: binding.clone(),
	};
	let outcome = owner.complete(&binding, b"MECHANISM_TEST_ONLY", &authority, &observer)?;
	println!(
		"{}",
		serde_json::to_string(&outcome).map_err(io::Error::other)?
	);
	Ok(())
}
