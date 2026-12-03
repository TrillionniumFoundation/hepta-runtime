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

//! Stdio-only qualification binary; no checkpoint paths or external effects.

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
	let input = std::io::stdin();
	let output = std::io::stdout();
	match hepta_wisa_typed_qualification::wire::run(&mut input.lock(), &mut output.lock()) {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			let _ = writeln!(
				output.lock(),
				"{{\"schema\":\"hepta-wisa-typed-v1\",\"status\":\"rejected\",\"error\":\"{error}\"}}"
			);
			ExitCode::from(2)
		}
	}
}
