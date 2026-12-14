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

//! Bound, replay or build the fixed native offline neuron analysis.
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf, process::Command};
fn sha(b: &[u8]) -> String {
	Sha256::digest(b)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
	let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
	let out = PathBuf::from(env::var("OUT_DIR")?);
	let manifest = root.join("hia/manifest.json");
	println!("cargo:rerun-if-changed={}", manifest.display());
	let pins: serde_json::Value = serde_json::from_slice(&fs::read(manifest)?)?;
	if env::var("TARGET")? != pins["target"].as_str().ok_or("target identity")? {
		return Err("HIA target differs from pinned ISA and ABI".into());
	}
	let mut objects = Vec::new();
	for name in ["w17_exchange", "w17_choose", "w17_ndu"] {
		let source = root.join(format!("hia/{name}.hepta"));
		let hex = root.join(format!("hia/{name}.elf.hex"));
		println!("cargo:rerun-if-changed={}", source.display());
		println!("cargo:rerun-if-changed={}", hex.display());
		if pins["kernels"][name]["source"].as_str() != Some(sha(&fs::read(source)?).as_str()) {
			return Err(format!("source hash {name}").into());
		}
		let s = fs::read_to_string(hex)?;
		let s = s.trim();
		if s.len() % 2 != 0 || !s.is_ascii() {
			return Err("ELF hex".into());
		}
		let bytes = (0..s.len())
			.step_by(2)
			.map(|i| u8::from_str_radix(&s[i..i + 2], 16))
			.collect::<Result<Vec<_>, _>>()?;
		if pins["kernels"][name]["object"].as_str() != Some(sha(&bytes).as_str())
			|| pins["kernels"][name]["size"].as_u64() != Some(bytes.len() as u64)
		{
			return Err(format!("object hash/size {name}").into());
		}
		let path = out.join(format!("{name}.o"));
		fs::write(&path, bytes)?;
		objects.push(path);
	}
	let archive = out.join("libhepta_weight_hia.a");
	let status = Command::new("ar")
		.arg("crsD")
		.arg(&archive)
		.args(&objects)
		.status()?;
	if !status.success() {
		return Err("static archive creation failed".into());
	}
	println!("cargo:rustc-link-search=native={}", out.display());
	println!("cargo:rustc-link-lib=static=hepta_weight_hia");
	Ok(())
}
