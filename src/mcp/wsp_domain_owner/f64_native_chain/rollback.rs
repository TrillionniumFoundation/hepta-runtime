// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Restricted VERIFIED/ROLLBACK_REQUIRED -> RESTORED reference for the qualified gate.
//! This is frame arithmetic only; observed inverse and terminal authority are separate.
use super::artifact::{hex, sha, unhex};
use anyhow::{bail, Result};
pub(crate) const GATE_SHA: &str =
	"b51ae0709c8cc7b1d132ae41e15f20cee119d0a74e78be1667aa740119f9b428";
pub(crate) const PROTOCOL: &str =
	"214db76bd9443fa92df354c5eea9ecdef1d35c6f929ca8836d4743a127bda985";
fn get(b: &[u8], p: usize) -> u64 {
	u64::from_le_bytes([
		b[p],
		b[p + 1],
		b[p + 2],
		b[p + 3],
		b[p + 4],
		b[p + 5],
		b[p + 6],
		b[p + 7],
	])
}
fn put(b: &mut [u8], p: usize, v: u64) {
	b[p..p + 8].copy_from_slice(&v.to_le_bytes());
}
fn zero(b: &[u8]) -> bool {
	b.iter().all(|v| *v == 0)
}
#[derive(Clone)]
pub(crate) struct PreparedRollback {
	pub before: Vec<u8>,
	pub event: Vec<u8>,
	pub after: Vec<u8>,
}
impl PreparedRollback {
	pub(crate) fn build(
		before: &[u8],
		controller: &[u8],
		controller_sha: &str,
		receipt: &str,
	) -> Result<Self> {
		if before.len() != 1024 || controller.len() != 800 || sha(controller) != controller_sha {
			bail!("full authenticated rollback controller/before required")
		}
		if before[..8] != *b"WSPDOM1\0"
			|| get(before, 8) != 1
			|| get(before, 88) != 2
			|| !matches!((get(before, 16), get(before, 80)), (4, 1) | (6, 2) | (6, 3))
			|| get(before, 32) == 0
			|| get(before, 32) != get(before, 72)
			|| get(before, 64) <= get(before, 72)
			|| get(before, 64) != get(before, 40)
			|| before[992..1024] != before[320..352]
			|| before[928..960] != before[800..832]
			|| !zero(&before[96..128])
			|| zero(&before[896..928])
			|| zero(&before[960..992])
		{
			bail!("only fully verified retained scope-2 VERIFY output")
		}
		for p in [24, 40, 48, 56] {
			if get(before, p) == u64::MAX {
				bail!("monotonic counter exhausted")
			}
		}
		for i in 0..24 {
			if zero(&before[128 + i * 32..160 + i * 32]) {
				bail!("zero model/authority binding")
			}
		}
		// The full controller's original bytes/qualification are pinned outside this
		// reference. Its state/bindings and rollback receipts are also checked here.
		if controller[..8] != *b"WSPTXV1\0"
			|| get(controller, 8) != 1
			|| get(controller, 16) != 10
			|| !matches!(get(controller, 24), 10 | 11)
			|| get(controller, 48) != 1
			|| !matches!(get(controller, 32), 0 | 1 | 3 | 7)
			|| !matches!(get(controller, 40), 0 | 2 | 3)
			|| !matches!(get(controller, 56), 0 | 1 | 2 | 4 | 17 | 18 | 20)
			|| zero(&controller[608..640])
			|| zero(&controller[736..768])
		{
			bail!("qualified original controller rollback state required")
		}
		for i in 0..17 {
			if controller[64 + i * 32..96 + i * 32] != before[128 + i * 32..160 + i * 32] {
				bail!("controller immutable binding differs")
			}
		}
		let mask = get(controller, 32);
		for i in 0..3 {
			if zero(&controller[640 + i * 32..672 + i * 32]) == ((mask & (1 << i)) != 0) {
				bail!("controller gate mask/receipt mismatch")
			}
		}
		let receipt = unhex(receipt, 32)?;
		if zero(&receipt) || receipt == before[960..992] {
			bail!("new inverse-bound receipt required")
		}
		let mut event = vec![0; 2048];
		event[..8].copy_from_slice(b"WSPDEV1\0");
		put(&mut event, 8, 1);
		put(&mut event, 16, 6);
		put(&mut event, 64, 2);
		for (e, s) in [
			(24, 16),
			(32, 24),
			(40, 32),
			(48, 48),
			(56, 56),
			(88, 64),
			(96, 40),
			(104, 72),
		] {
			put(&mut event, e, get(before, s));
		}
		event[128..896].copy_from_slice(&before[128..896]);
		event[896..1696].copy_from_slice(controller);
		event[1952..1984].copy_from_slice(&receipt);
		event[1984..2016].copy_from_slice(&before[960..992]);
		let mut after = before.to_vec();
		put(&mut after, 16, 7);
		put(&mut after, 24, get(before, 24) + 1);
		put(&mut after, 40, get(before, 40) + 1);
		put(&mut after, 32, get(before, 40) + 1);
		put(&mut after, 48, get(before, 48) + 1);
		put(&mut after, 56, get(before, 56) + 1);
		after[896..928].copy_from_slice(&controller[608..640]);
		after[960..992].copy_from_slice(&receipt);
		after[992..1024].copy_from_slice(&before[320..352]);
		Ok(Self {
			before: before.to_vec(),
			event,
			after,
		})
	}
	pub(crate) fn inspect(&self, status: u64, output: &[u8]) -> Result<()> {
		if output.len() != 1024 {
			bail!("complete rollback output required")
		}
		if status == 1024 {
			if output != self.after {
				bail!("whole rollback state differs")
			}
		} else if output.iter().any(|v| *v != 0xa5) {
			bail!("refused rollback wrote output")
		}
		Ok(())
	}
	pub(crate) fn handle(&self) -> serde_json::Value {
		serde_json::json!({"schema":"wsp-f64-research-restored-handle.v1","generation":get(&self.after,32).to_string(),
			"high_water":get(&self.after,40).to_string(),"epoch":get(&self.after,48).to_string(),
			"revocation":get(&self.after,56).to_string(),"artifact_sha256":hex(&self.after[992..1024]),
			"native_state_sha256":sha(&self.after),"production_adoption":false})
	}
}
#[cfg(test)]
#[path = "rollback_tests.rs"]
mod tests;
