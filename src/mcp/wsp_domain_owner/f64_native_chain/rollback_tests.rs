// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Exact synthetic state-transition controls; no native calls or quality claim.
use super::*;
fn fixture(phase: u64, verdict: u64) -> (Vec<u8>, Vec<u8>) {
	let mut s = vec![0; 1024];
	s[..8].copy_from_slice(b"WSPDOM1\0");
	for (p, v) in [
		(8, 1),
		(16, phase),
		(24, 4),
		(32, 1),
		(40, 2),
		(48, 0),
		(56, 0),
		(64, 2),
		(72, 1),
		(80, verdict),
		(88, 2),
	] {
		put(&mut s, p, v)
	}
	for i in 0..24 {
		s[128 + i * 32..160 + i * 32].fill((i + 1) as u8)
	}
	let parent = s[320..352].to_vec();
	s[992..1024].copy_from_slice(&parent);
	let cert = s[800..832].to_vec();
	s[928..960].copy_from_slice(&cert);
	s[896..928].fill(70);
	s[960..992].fill(71);
	let mut c = vec![0; 800];
	c[..8].copy_from_slice(b"WSPTXV1\0");
	for (p, v) in [
		(8, 1),
		(16, 10),
		(24, 11),
		(32, 7),
		(40, 0),
		(48, 1),
		(56, 0),
	] {
		put(&mut c, p, v)
	}
	c[64..608].copy_from_slice(&s[128..672]);
	c[608..768].fill(72);
	(s, c)
}
#[test]
fn pass_restores_with_new_generation_epoch_and_revocation() {
	let (s, c) = fixture(4, 1);
	let r = PreparedRollback::build(&s, &c, &sha(&c), &"4".repeat(64)).unwrap();
	assert_eq!(get(&r.after, 16), 7);
	assert_eq!(get(&r.after, 32), 3);
	assert_eq!(get(&r.after, 48), 1);
	assert_eq!(get(&r.after, 56), 1);
	assert_eq!(r.after[992..1024], s[320..352]);
	r.inspect(1024, &r.after).unwrap();
}
#[test]
fn known_fail_and_unresolved_also_restore() {
	for verdict in [2, 3] {
		let (s, c) = fixture(6, verdict);
		let r = PreparedRollback::build(&s, &c, &sha(&c), &"4".repeat(64)).unwrap();
		assert_eq!(get(&r.after, 80), verdict);
		assert_eq!(get(&r.after, 16), 7);
	}
}
#[test]
fn counter_exhaustion_has_no_wrapped_state() {
	let (mut s, c) = fixture(4, 1);
	put(&mut s, 48, u64::MAX);
	assert!(PreparedRollback::build(&s, &c, &sha(&c), &"4".repeat(64)).is_err());
}
#[test]
fn original_controller_must_match_all_model_bindings() {
	let (s, mut c) = fixture(4, 1);
	c[64] ^= 1;
	assert!(PreparedRollback::build(&s, &c, &sha(&c), &"4".repeat(64)).is_err());
}
#[test]
fn stale_receipt_rejected() {
	let (s, c) = fixture(4, 1);
	assert!(PreparedRollback::build(&s, &c, &sha(&c), &hex(&s[960..992])).is_err());
}
#[test]
fn high_return_is_full_width_and_refusal_output_untouched() {
	let (s, c) = fixture(4, 1);
	let r = PreparedRollback::build(&s, &c, &sha(&c), &"4".repeat(64)).unwrap();
	r.inspect((1u64 << 32) + 1024, &vec![0xa5; 1024]).unwrap();
	assert!(r.inspect((1u64 << 32) + 1024, &r.after).is_err());
}
