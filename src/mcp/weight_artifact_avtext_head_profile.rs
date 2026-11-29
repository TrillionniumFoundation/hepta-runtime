// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact source-bound cached inputs and original score arrays for one selected head.
//! Validation hashes every section before any feature, label, weight or score decode.

use super::{digest, Result};

pub const WIDTH: usize = 96;
pub const EMBED: usize = 256;
pub const TEXT_ROWS: usize = 72;
pub const DEV_ROWS: usize = 1147;
pub const HELD_ROWS: usize = 1311;
pub const HEAD_WORDS: usize = WIDTH * EMBED;
pub const HEAD_BYTES: usize = HEAD_WORDS * 4;
pub const SCORE_WORDS: usize = (DEV_ROWS + HELD_ROWS) * TEXT_ROWS;
pub const SCORE_BYTES: usize = SCORE_WORDS * 4;
pub const HEADER_BYTES: usize = 432;
pub const PACKET_BYTES: usize = 2_604_032;
pub const PARENT_HEAD_SHA: &str =
	"924d85cd40b5bc7896d15c1ecdc4c8a9274e7bd0c33ede264e88e5bdcb5950c9";
pub const SELECTED_HEAD_SHA: &str =
	"0a79c170795c7e7a0ef21a599420e4be157a3e402245d49e12b1982fc94acefd";
pub const CONTEXT: [&str; 12] = [
	"255031c5ddab84733967a3dc595c6075dbfce0e4b1f912e50e03b311c466b94b",
	"cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4",
	"af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2",
	"8925db7ec42bab0d38a13795201f95371146bf6c584fd805b13dd4bef4dee5f9",
	"c7f9e3443c9403cc0603c9bae32434323d59fcc89c4166fd7f62c547192580e1",
	"0b70d71f124ff31e37aaf3a41d5600ef0b2fb9efc57896479ec130cb3437b665",
	"847ae7bf8cbfd00822b10912ea3307a96dee5e72fa1fab98fd3ae3ac86502b22",
	"ddb63e3c6929487c5392263f454cafbc6df3e7a08e9c69b380004c97b96e345c",
	"0c671dba0a0170d94a1946b1eb6823fdc39ad867971490f64f100ee6ed52000b",
	"9eb8c43b8c50f39d5c0739c420f4c574a556ab0b1bdbf712441d427270e6e973",
	"2328459a7249f32d1aab00b5bdb33c0644607a716c0b57fcfe5f4ac3e7691212",
	"8041da6fae3b391bdac5e9391e7eafadfceb6608f2de77396f94495019a84032",
];

#[derive(Clone, Copy, Debug)]
pub struct Section {
	pub name: &'static str,
	pub bytes: usize,
	pub sha256: &'static str,
}

pub const SECTIONS: [Section; 11] = [
	Section {
		name: "selected_head_256x96",
		bytes: 98_304,
		sha256: SELECTED_HEAD_SHA,
	},
	Section {
		name: "original_W0_96x256",
		bytes: 98_304,
		sha256: "ce4f5c1d22af0c249530d38bba2fd6505e0a7f6b45bd415d7a7da8f7df350dc6",
	},
	Section {
		name: "text_72x96",
		bytes: 27_648,
		sha256: "72d63872a00e4d0eaa16dd2d25660932078972f57f449595c99e4c69d1e4ec7b",
	},
	Section {
		name: "dev_1147x96",
		bytes: 440_448,
		sha256: "94d10b3d53f853494c3d5af15361d2b823609005fcf6f6b48325745a8823a568",
	},
	Section {
		name: "dev_labels_i64le",
		bytes: 9_176,
		sha256: "3b92c0f686c7f7b0ad2f6cce8ef830f6e01286c44c9ff064cddb84efedac68e0",
	},
	Section {
		name: "held_1311x96",
		bytes: 503_424,
		sha256: "9d75ddb24fb956659d4933b32fd842aefeca73fc41fccff4609f504dc0e0ea97",
	},
	Section {
		name: "held_labels_i64le",
		bytes: 10_488,
		sha256: "f43912cfc48ea1d98d7c90719f4c5eb2ba780024578e4f90fe1db3b924e1bdcd",
	},
	Section {
		name: "dev_parent_logits_f32le",
		bytes: 330_336,
		sha256: "a7b3c5700b227013c6f8a1b690a06c109abbdcd4e1b6cb97e3cfab37d2743e81",
	},
	Section {
		name: "dev_selected_logits_f32le",
		bytes: 330_336,
		sha256: "7fc23db5794c6cb22a1bc48529f95664e6102543455bf42e46ae84af75c7316e",
	},
	Section {
		name: "held_parent_logits_f32le",
		bytes: 377_568,
		sha256: "bdf063a0145994d06bab602c03c467a8587169170ec202c1b12a1758f920f518",
	},
	Section {
		name: "held_selected_logits_f32le",
		bytes: 377_568,
		sha256: "c93831c54711a6e791d6e71a4698029eea3571b6daa27cb948a90a6ab6dc3383",
	},
];

pub fn header() -> Result<Vec<u8>> {
	let mut raw = b"AVHEADP1".to_vec();
	for word in [1u32, 96, 256, 72, 1147, 1311, 4, 5, 7, 32] {
		raw.extend_from_slice(&word.to_le_bytes());
	}
	for sha in CONTEXT {
		for i in (0..64).step_by(2) {
			raw.push(u8::from_str_radix(&sha[i..i + 2], 16).map_err(|_| "source digest")?);
		}
	}
	if raw.len() != HEADER_BYTES {
		return Err("source packet header extent".into());
	}
	Ok(raw)
}

#[derive(Clone, Copy)]
pub struct Packet<'a> {
	pub selected_head: &'a [u8],
	pub original_w0: &'a [u8],
	pub text: &'a [u8],
	pub dev: &'a [u8],
	pub dev_labels: &'a [u8],
	pub held: &'a [u8],
	pub held_labels: &'a [u8],
	pub dev_parent: &'a [u8],
	pub dev_selected: &'a [u8],
	pub held_parent: &'a [u8],
	pub held_selected: &'a [u8],
}

/// This authenticates bytes only: no F32 or label decoding and no neural evaluation.
pub fn validate(raw: &[u8]) -> Result<Packet<'_>> {
	if raw.len() != PACKET_BYTES || raw[..HEADER_BYTES] != header()? {
		return Err("fixed head packet dimensions, source lineage or extent differs".into());
	}
	let mut offset = HEADER_BYTES;
	let mut sections = Vec::with_capacity(SECTIONS.len());
	for expected in SECTIONS {
		let end = offset
			.checked_add(expected.bytes)
			.ok_or("section extent overflow")?;
		let bytes = raw.get(offset..end).ok_or("missing fixed section")?;
		if digest(bytes) != expected.sha256 {
			return Err(format!(
				"fixed head packet section differs: {}",
				expected.name
			));
		}
		sections.push(bytes);
		offset = end;
	}
	if offset != raw.len() {
		return Err("fixed packet trailing bytes".into());
	}
	Ok(Packet {
		selected_head: sections[0],
		original_w0: sections[1],
		text: sections[2],
		dev: sections[3],
		dev_labels: sections[4],
		held: sections[5],
		held_labels: sections[6],
		dev_parent: sections[7],
		dev_selected: sections[8],
		held_parent: sections[9],
		held_selected: sections[10],
	})
}
