// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable byte ranges are admitted only after complete original source SHA verification.

pub struct Member {
	pub offset: usize,
	pub compressed: usize,
	pub decoded: usize,
	pub sha256: &'static str,
}

pub struct Parent {
	pub seed: u32,
	pub checkpoint_sha256: &'static str,
	pub held_sha256: &'static str,
	pub storage_sha256: &'static str,
	pub weights: Member,
	pub text: Member,
	pub features: Member,
	pub labels: Member,
}

pub const PARENTS: &[Parent] = &[
	Parent {
		seed: 137,
		checkpoint_sha256: "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4",
		held_sha256: "8925db7ec42bab0d38a13795201f95371146bf6c584fd805b13dd4bef4dee5f9",
		storage_sha256: "924d85cd40b5bc7896d15c1ecdc4c8a9274e7bd0c33ede264e88e5bdcb5950c9",
		weights: Member {
			offset: 25820,
			compressed: 90105,
			decoded: 98432,
			sha256: "643cf5693d0cecc6c1c52c68fe19b3fb41cdbf49005338f7b5e0e023e557653c",
		},
		text: Member {
			offset: 58,
			compressed: 25706,
			decoded: 27776,
			sha256: "ab5ba70b884214afc058c1c401f20aaf2a6c82e4f3899ffc6d2525d7bcee2597",
		},
		features: Member {
			offset: 115983,
			compressed: 466327,
			decoded: 503552,
			sha256: "5a3186d0b5c9ba23524f0ff0bf5ea84a42e9b877cf996dc859a720b0b35c590f",
		},
		labels: Member {
			offset: 582370,
			compressed: 329,
			decoded: 10616,
			sha256: "6f7642cd60fd27e5e2e2106c426468ace0d2f2cbe91030de661353eba72bd1cd",
		},
	},
	Parent {
		seed: 311,
		checkpoint_sha256: "674e1489cf3020d9013aa3ade1fbca8b99e235a21ee04de8012e862c8ed28bba",
		held_sha256: "4e75be227a493d057dda4231211e1b4e56cec6c69730bfd1dbbd72caaad62ea3",
		storage_sha256: "597acb2d8f7f47b057acd84350705415ba65268d1cbd57e1056bb2f9871b5391",
		weights: Member {
			offset: 25845,
			compressed: 90096,
			decoded: 98432,
			sha256: "bf33a78e57ab1ec28e6abdbb4df65c73808f458c182a7ab4ee2a1743cb7b6f64",
		},
		text: Member {
			offset: 58,
			compressed: 25731,
			decoded: 27776,
			sha256: "f2bb25fea0a75fc075fc719de94a376418a13c6bf371a8ce1fe80909ecf45a40",
		},
		features: Member {
			offset: 115999,
			compressed: 466607,
			decoded: 503552,
			sha256: "ed1e873335e90b16c5132dd1dec6e31e2847f2acd9141c3ec8fbdc49d11d5ba8",
		},
		labels: Member {
			offset: 582666,
			compressed: 329,
			decoded: 10616,
			sha256: "6f7642cd60fd27e5e2e2106c426468ace0d2f2cbe91030de661353eba72bd1cd",
		},
	},
	Parent {
		seed: 557,
		checkpoint_sha256: "8e31faf9f7e9a8f11474ebe1ccb3db2f87aaedf20f85e543969e128e2fb79dc8",
		held_sha256: "85a415616090f7b6b5d0cd5556dab0d6431a85e7903aef3509c2ddac33063d0d",
		storage_sha256: "ca1df62ec337e09ed3e19674f0858a23ed1e49ba6e7195504960a2ce4c0f9a93",
		weights: Member {
			offset: 25810,
			compressed: 90088,
			decoded: 98432,
			sha256: "f55328d45d2e29bbde383d3c6e5d6015bd148d52a8c84ed2efb5a02d06d75f14",
		},
		text: Member {
			offset: 58,
			compressed: 25696,
			decoded: 27776,
			sha256: "a05c8569d8af1f77994bfb44c356d5de15d501fa71768aaa5f63e89f5c8b066b",
		},
		features: Member {
			offset: 115956,
			compressed: 466555,
			decoded: 503552,
			sha256: "eddf043875e21f95900e723c3980dd81c1d818ad21d4b580e3306728fbc452a5",
		},
		labels: Member {
			offset: 582571,
			compressed: 329,
			decoded: 10616,
			sha256: "6f7642cd60fd27e5e2e2106c426468ace0d2f2cbe91030de661353eba72bd1cd",
		},
	},
];
