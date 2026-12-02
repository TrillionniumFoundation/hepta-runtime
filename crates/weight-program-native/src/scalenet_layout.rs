// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A separate fixed canonical state family; the smaller safetensors family is unchanged.
use crate::json as encoding;
use anyhow::{ensure, Result};
use serde::Deserialize;

pub(super) const WORDS: usize = 1_047_612;
pub(super) const BYTES: usize = WORDS * 4;
pub(super) const EDIT_WORDS: usize = 3_264;
pub(super) const EDIT_START: usize = 960_616;
pub(super) const EDIT_END: usize = 963_880;
pub(super) const EDIT_NAMES: [&str; 4] =
	["center", "head.0.weight", "head.1.weight", "head.2.weight"];
pub(super) const MAX_LAYOUT: usize = 4_096;
#[derive(Clone, Copy)]
pub(super) struct Spec {
	pub name: &'static str,
	pub shape: &'static [usize],
	pub offset: usize,
	pub count: usize,
}
pub(super) const SPECS: [Spec; 30] = [
	Spec {
		name: "cells.0.at",
		shape: &[12],
		offset: 0,
		count: 12,
	},
	Spec {
		name: "cells.0.edges",
		shape: &[12],
		offset: 12,
		count: 12,
	},
	Spec {
		name: "cells.0.equity",
		shape: &[12],
		offset: 24,
		count: 12,
	},
	Spec {
		name: "cells.0.fb.bias",
		shape: &[692],
		offset: 36,
		count: 692,
	},
	Spec {
		name: "cells.0.fb.weight",
		shape: &[692, 346],
		offset: 728,
		count: 239432,
	},
	Spec {
		name: "cells.0.inp.bias",
		shape: &[692],
		offset: 240160,
		count: 692,
	},
	Spec {
		name: "cells.0.inp.weight",
		shape: &[692, 346],
		offset: 240852,
		count: 239432,
	},
	Spec {
		name: "cells.0.loss",
		shape: &[12],
		offset: 480284,
		count: 12,
	},
	Spec {
		name: "cells.0.reset",
		shape: &[12],
		offset: 480296,
		count: 12,
	},
	Spec {
		name: "cells.1.at",
		shape: &[12],
		offset: 480308,
		count: 12,
	},
	Spec {
		name: "cells.1.edges",
		shape: &[12],
		offset: 480320,
		count: 12,
	},
	Spec {
		name: "cells.1.equity",
		shape: &[12],
		offset: 480332,
		count: 12,
	},
	Spec {
		name: "cells.1.fb.bias",
		shape: &[692],
		offset: 480344,
		count: 692,
	},
	Spec {
		name: "cells.1.fb.weight",
		shape: &[692, 346],
		offset: 481036,
		count: 239432,
	},
	Spec {
		name: "cells.1.inp.bias",
		shape: &[692],
		offset: 720468,
		count: 692,
	},
	Spec {
		name: "cells.1.inp.weight",
		shape: &[692, 346],
		offset: 721160,
		count: 239432,
	},
	Spec {
		name: "cells.1.loss",
		shape: &[12],
		offset: 960592,
		count: 12,
	},
	Spec {
		name: "cells.1.reset",
		shape: &[12],
		offset: 960604,
		count: 12,
	},
	Spec {
		name: "center",
		shape: &[3, 64],
		offset: 960616,
		count: 192,
	},
	Spec {
		name: "head.0.weight",
		shape: &[16, 64],
		offset: 960808,
		count: 1024,
	},
	Spec {
		name: "head.1.weight",
		shape: &[16, 64],
		offset: 961832,
		count: 1024,
	},
	Spec {
		name: "head.2.weight",
		shape: &[16, 64],
		offset: 962856,
		count: 1024,
	},
	Spec {
		name: "maps.0.bias",
		shape: &[346],
		offset: 963880,
		count: 346,
	},
	Spec {
		name: "maps.0.weight",
		shape: &[346, 48],
		offset: 964226,
		count: 16608,
	},
	Spec {
		name: "maps.1.bias",
		shape: &[346],
		offset: 980834,
		count: 346,
	},
	Spec {
		name: "maps.1.weight",
		shape: &[346, 48],
		offset: 981180,
		count: 16608,
	},
	Spec {
		name: "maps.2.bias",
		shape: &[346],
		offset: 997788,
		count: 346,
	},
	Spec {
		name: "maps.2.weight",
		shape: &[346, 7],
		offset: 998134,
		count: 2422,
	},
	Spec {
		name: "pos",
		shape: &[8, 346],
		offset: 1000556,
		count: 2768,
	},
	Spec {
		name: "proj",
		shape: &[692, 64],
		offset: 1003324,
		count: 44288,
	},
];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tensor {
	name: String,
	shape: Vec<usize>,
	word_offset: usize,
	count: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Layout {
	schema: String,
	storage: String,
	total_words: usize,
	editable_names: Vec<String>,
	tensors: Vec<Tensor>,
}
pub(super) fn validate(raw: &[u8], expected: &str) -> Result<()> {
	ensure!(
		!raw.is_empty() && raw.len() <= MAX_LAYOUT,
		"bounded complete layout required"
	);
	encoding::bind(raw, expected)?;
	let layout: Layout = serde_json::from_value(encoding::parse(raw)?)?;
	ensure!(
		layout.schema == "hepta.scalenet.complete-f32-layout.v1"
			&& layout.storage == "F32_LE"
			&& layout.total_words == WORDS
			&& layout
				.editable_names
				.iter()
				.map(String::as_str)
				.eq(EDIT_NAMES)
			&& layout.tensors.len() == SPECS.len(),
		"unsupported canonical state family"
	);
	let mut end = 0usize;
	for (actual, expected) in layout.tensors.iter().zip(SPECS) {
		let count = actual
			.shape
			.iter()
			.try_fold(1usize, |a, b| a.checked_mul(*b))
			.ok_or_else(|| anyhow::anyhow!("shape product overflow"))?;
		ensure!(
			actual.name == expected.name
				&& actual.shape.as_slice() == expected.shape
				&& actual.word_offset == expected.offset
				&& actual.word_offset == end
				&& actual.count == expected.count
				&& actual.count == count,
			"canonical tensor name, shape or complete nonoverlapping extent mismatch"
		);
		end = end
			.checked_add(actual.count)
			.ok_or_else(|| anyhow::anyhow!("tensor extent overflow"))?;
	}
	ensure!(end == WORDS, "complete canonical state coverage required");
	Ok(())
}
