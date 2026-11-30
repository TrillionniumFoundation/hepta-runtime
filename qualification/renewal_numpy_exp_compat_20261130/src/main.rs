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
//! One bounded binary frame, with no model or source authority.
use hepta_renewal_numpy_exp_compat::{run_frame, REQUEST_MAX_BYTES};
use std::io::{Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    std::io::stdin().take((REQUEST_MAX_BYTES + 1) as u64).read_to_end(&mut input)?;
    let result = run_frame(&input)?;
    std::io::stdout().write_all(&result)?;
    std::io::stdout().flush()?;
    Ok(())
}
