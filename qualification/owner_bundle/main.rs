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

//! Command-line replay of the shared owner semantic checker.
use anyhow::{ensure, Result};
use hepta_weight_program_native::json;
fn main() -> Result<()> {
	let args: Vec<_> = std::env::args().collect();
	ensure!(
		args.len() == 3,
		"request and retained-report paths required"
	);
	let input = std::fs::read(&args[1])?;
	let raw = std::fs::read(&args[2])?;
	ensure!(
		raw.len() <= hepta_weight_program_native::MAX_OUTPUT_BYTES,
		"complete retained report bound"
	);
	let result = owner_bundle_qualification::review(&input, &json::parse(&raw)?)?;
	println!("{}", serde_json::to_string(&result)?);
	Ok(())
}
