// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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
//! Fixed whole-file original PT admission only. No source mutation or parameter output.
use anyhow::{ensure, Result};
use hepta_scalenet_pt_core_research::{admit_original, sha};
use serde_json::json;
use std::io::Read;

fn main() -> Result<()> {
	let args: Vec<_> = std::env::args_os().collect();
	ensure!(args.len() == 2, "original-layout-inspect original.pt");
	let mut raw = Vec::new();
	std::fs::File::open(&args[1])?
		.take(8 * 1024 * 1024 + 1)
		.read_to_end(&mut raw)?;
	ensure!(raw.len() == 4_200_045, "fixed original file byte bound");
	let _original = admit_original(&raw)?;
	let record = json!({
		"schema":"hepta.scalenet.native-original-layout.readonly.v1",
		"checkpoint_bytes":raw.len(),"checkpoint_sha256":sha(&raw),
		"compiled_layout_sha256":sha(include_bytes!("../original_profiles.json")),
		"whole_original_and_all36_member_pins_verified":true,
		"selected_four_storage_alias_shape_dtype_and_finite_words_verified":true,
		"pickle_executed":false,"torch_loads":0,"model_forwards":0,
		"candidate_created":false,"parameter_values_output":false,
		"source_modified":false,"runtime_owner_admitted":false,
		"mutation_authority_granted":false,"quality_verified":false,"promotion":false,
	});
	println!("{}", serde_json::to_string(&record)?);
	Ok(())
}
