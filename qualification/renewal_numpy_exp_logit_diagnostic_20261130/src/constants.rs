// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact pinned NumPy/SVML table words. Third-party notices are retained in vendor.

pub(crate) const TH: [u64; 16] = [
	0x3ff0000000000000,
	0x3ff0b5586cf9890f,
	0x3ff172b83c7d517b,
	0x3ff2387a6e756238,
	0x3ff306fe0a31b715,
	0x3ff3dea64c123422,
	0x3ff4bfdad5362a27,
	0x3ff5ab07dd485429,
	0x3ff6a09e667f3bcd,
	0x3ff7a11473eb0187,
	0x3ff8ace5422aa0db,
	0x3ff9c49182a3f090,
	0x3ffae89f995ad3ad,
	0x3ffc199bdd85529c,
	0x3ffd5818dcfba487,
	0x3ffea4afa2a490da,
];

pub(crate) const TLR: [u64; 16] = [
	0x0000000000000000,
	0x3c979aa65d837b6d,
	0xbc801b15eaa59348,
	0x3c968efde3a8a894,
	0x3c834d754db0abb6,
	0x3c859f48a72a4c6d,
	0x3c7690cebb7aafb0,
	0x3c9063e1e21c5409,
	0xbc93b3efbf5e2228,
	0xbc7b32dcb94da51d,
	0x3c8db72fc1f0eab4,
	0x3c71affc2b91ce27,
	0x3c8c1a7792cb3387,
	0x3c736eae30af0cb3,
	0x3c74a385a63d07a7,
	0xbc8ff7128fd391f0,
];

pub(crate) const LOG2_E: u64 = 0x3ff71547652b82fe;
pub(crate) const SHIFT_A: u64 = 0x42f8000000003ff0;
pub(crate) const LN2_HI: u64 = 0x3fe62e42fefa39ef;
pub(crate) const LN2_LO: u64 = 0x3c7abc9e3b39803f;
pub(crate) const R_MASK: u64 = 0xbfffffffffffffff;
pub(crate) const C6: u64 = 0x3f57411836940c04;
pub(crate) const C5: u64 = 0x3f81101cbbc265c0;
pub(crate) const C4: u64 = 0x3fa55557242d68fe;
pub(crate) const C3: u64 = 0x3fc5555553939732;
pub(crate) const C2: u64 = 0x3fe000000000d008;
pub(crate) const C1: u64 = 0x3fefffffffffff70;
