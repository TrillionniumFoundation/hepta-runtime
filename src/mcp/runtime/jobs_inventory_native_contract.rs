// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact source identity and binary artifact-manifest layout shared with Cargo.

pub const MAGIC: &[u8; 8] = b"PJPNI001";
pub const MANIFEST_BYTES: usize = 32 + 3 * 112;
pub const SOURCE_LENGTHS: [usize; 3] = [25_774, 110_728, 20_334];
pub const SOURCE_PINS: [[u8; 32]; 3] = [
	[
		166, 28, 153, 29, 23, 28, 11, 55, 172, 79, 27, 26, 15, 155, 180, 141, 198, 37, 17, 31, 137,
		160, 115, 250, 110, 219, 233, 107, 253, 27, 164, 82,
	],
	[
		49, 118, 214, 230, 175, 232, 172, 251, 191, 77, 148, 34, 252, 53, 182, 167, 227, 4, 63, 72,
		243, 211, 49, 248, 5, 17, 117, 227, 136, 32, 194, 188,
	],
	[
		10, 170, 140, 77, 4, 141, 194, 238, 82, 126, 168, 144, 221, 166, 143, 23, 225, 240, 74, 34,
		188, 48, 109, 4, 46, 251, 230, 211, 233, 170, 155, 58,
	],
];
