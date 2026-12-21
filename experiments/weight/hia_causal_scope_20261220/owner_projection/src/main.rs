// Copyright 2026 Muvon Un Limited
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

//! Standalone archived owner verification command.
use std::os::unix::fs::OpenOptionsExt;
use std::{fs::OpenOptions, io::Write, path::PathBuf};
fn run() -> Result<(), String> {
	let args: Vec<String> = std::env::args().collect();
	if args.len() != 2 && args.len() != 4 {
		return Err(
			"usage: owner-projection EVIDENCE_ROOT [--private-projection OUTPUT]".to_owned(),
		);
	}
	if args.len() == 4 && args[2] != "--private-projection" {
		return Err("ARGUMENTS".to_owned());
	}
	let pair = owner_projection::verify_pair(&PathBuf::from(&args[1]))?;
	if args.len() == 4 {
		let mut f = OpenOptions::new()
			.write(true)
			.create_new(true)
			.mode(0o600)
			.open(&args[3])
			.map_err(|_| "PRIVATE_OUTPUT_CREATE".to_owned())?;
		f.write_all(&pair.private_json()?)
			.map_err(|_| "PRIVATE_OUTPUT_WRITE".to_owned())?;
		f.sync_all().map_err(|_| "PRIVATE_OUTPUT_SYNC".to_owned())?;
	}
	println!(
		"{}",
		serde_json::to_string_pretty(&pair.sanitized_summary()).map_err(|_| "SUMMARY".to_owned())?
	);
	Ok(())
}
fn main() {
	if let Err(e) = run() {
		eprintln!("{e}");
		std::process::exit(1);
	}
}
