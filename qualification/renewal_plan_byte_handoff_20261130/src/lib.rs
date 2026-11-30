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
//! Standalone export of the same typed Plan-to-byte bridge embedded by Runtime.
use hepta_renewal_bias_wire_research as wire;
use hepta_renewal_single_bias_research as bias;
#[cfg(test)]
use hepta_renewal_exact_envelope_research as envelope;
mod mcp;
pub use mcp::{prepare_verified, UnownedVerifiedCandidate, Work};
