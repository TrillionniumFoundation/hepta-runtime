// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Small consumer arithmetic cases; no HIA, model, saved-state or dot execution.
use super::*;

#[test]
fn exact_words_preserve_signed_zero_as_equal_and_reject_nonfinite() {
	assert_eq!(f32_units(0).unwrap(), f32_units(1 << 31).unwrap());
	assert_eq!(f64_units(0).unwrap(), f64_units(1 << 63).unwrap());
	assert_eq!(f32_units(1).unwrap(), BigInt::from(1_u8));
	assert_eq!(f64_units(1).unwrap(), BigInt::from(1_u8));
	assert!(f32_units(0x7f800000).is_err());
	assert!(f64_units(0x7ff8000000000001).is_err());
}

#[test]
fn legal_terminal_ties_keep_the_first_legal_index() {
	let s = Screen::new(&[0; 147], &[0; 147]).unwrap();
	let q = [0, 0, 0, 0, 1 << 63, 0];
	assert_eq!(
		s.decide(&q, 0b110001).unwrap(),
		Decision {
			saved_action: 0,
			stable: true
		}
	);
	assert_eq!(
		s.decide(&q, 0b110000).unwrap(),
		Decision {
			saved_action: 4,
			stable: true
		}
	);
	assert!(s.decide(&q, 0).is_err());
	assert!(s.decide(&q, 64).is_err());
}

#[test]
fn unchanged_nonzero_editable_row_retains_two_roundoff_terms() {
	let mut q = [0; 147];
	q[48] = 0x3f800000;
	let s = Screen::new(&q, &q).unwrap();
	assert!(s.error_numerators[1] > BigUint::from(0_u8));
	assert_eq!(s.difference_l1[0], BigUint::from(0_u8));
	let words = [0, 0, 0, 0, 0, 0];
	assert_eq!(
		s.decide(&words, 3).unwrap(),
		Decision {
			saved_action: 0,
			stable: false
		}
	);
}

#[test]
fn exact_strict_and_weak_gap_boundary_differ_by_index() {
	let mut s = Screen::new(&[0; 147], &[0; 147]).unwrap();
	// Set exactly E[1]=1 without any floating-point construction.
	s.error_numerators[1] = BigUint::from(GAMMA_DENOMINATOR) << 149_usize;
	let mut q = [0; 6];
	q[1] = 0x3ff0000000000000;
	assert_eq!(
		s.decide(&q, 0b000011).unwrap(),
		Decision {
			saved_action: 1,
			stable: false
		}
	);
	q[1] = 0xbff0000000000000;
	assert_eq!(
		s.decide(&q, 0b000011).unwrap(),
		Decision {
			saved_action: 0,
			stable: true
		}
	);
}

#[test]
fn malformed_extent_and_nonfinite_illegal_score_are_refused() {
	assert!(Screen::new(&[0; 146], &[0; 147]).is_err());
	let s = Screen::new(&[0; 147], &[0; 147]).unwrap();
	let mut q = [0; 6];
	q[5] = 0x7ff0000000000000;
	assert!(s.decide(&q, 1).is_err());
}
