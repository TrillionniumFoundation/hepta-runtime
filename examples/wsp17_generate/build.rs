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

//! Bind static HIA object code and source to the reviewed manifest before linking.

use sha2::{Digest, Sha256};
use std::{env, fs, io, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
	let root = env::var("CARGO_MANIFEST_DIR")?;
	let base = Path::new(&root);
	println!("cargo:rerun-if-changed=objects.json");
	let pins: serde_json::Value = serde_json::from_slice(&fs::read(base.join("objects.json"))?)?;
	for name in ["w17_exchange", "w17_group", "w17_review", "w17_choose"] {
		let obj = format!("target/hia/{name}.o");
		let src = if name == "w17_choose" {
			format!("{name}.hepta")
		} else {
			format!("../wsp17/{name}.hepta")
		};
		for (path, field) in [(src, "source"), (obj.clone(), "object")] {
			println!("cargo:rerun-if-changed={path}");
			let got = Sha256::digest(fs::read(base.join(path))?)
				.iter()
				.map(|b| format!("{b:02x}"))
				.collect::<String>();
			if pins[name][field].as_str() != Some(got.as_str()) {
				return Err(io::Error::other(format!("unexpected {field} for {name}")).into());
			}
		}
		println!("cargo:rustc-link-arg={}", base.join(obj).display());
	}
	Ok(())
}
