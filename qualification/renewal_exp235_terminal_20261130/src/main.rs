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
//! One bounded retained-raw4 frame; no model or graph execution.
use hepta_renewal_exp235_terminal::{run_frame, INPUT_MAX_BYTES};
use std::io::{Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    std::io::stdin().take((INPUT_MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    let output = run_frame(&bytes)?;
    std::io::stdout().write_all(&output)?;
    std::io::stdout().flush()?;
    Ok(())
}
