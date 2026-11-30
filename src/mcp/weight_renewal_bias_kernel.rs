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
//! One source body for standalone research and the owner-bound Runtime adapter.
//! No Cargo manifest/dependency or existing weight-journal identity changes.
use super::weight_renewal_q147 as byte_core;
use super::weight_semantic as envelope;

// This shared library also exposes coordinates unused by this fixed route.
#[allow(dead_code)]
#[path = "../../qualification/renewal_single_bias_20261129/src/kernel.rs"]
pub(super) mod bias;
// This shared library also exposes coordinates unused by this fixed route.
#[allow(dead_code)]
#[path = "../../qualification/renewal_single_bias_wire_20261129/src/kernel.rs"]
pub(super) mod wire;
// This shared library also exposes coordinates unused by this fixed route.
#[allow(dead_code)]
#[path = "../../qualification/renewal_plan_byte_handoff_20261130/src/mcp/kernel.rs"]
pub(super) mod handoff;
