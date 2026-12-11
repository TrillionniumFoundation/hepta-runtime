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

//! Share the existing policy-enforced runtime between the CLI/MCP server and
//! explicitly trusted in-process Rust adapters. This is one implementation,
//! not a second execution spine.
//!
//! Importing this library does not grant Hepta cell, model, or tool authority.
//! An embedding host must independently validate final-use authorization,
//! generation, and exact-payload binding before calling an effectful endpoint.

pub mod mcp;
pub mod utils;

/// Trusted native process facade; authorization remains with the embedding host.
pub mod native;

#[cfg(target_os = "linux")]
pub mod weight_laya_basis;
/// Isolated weight publication; the embedding host supplies evaluation authority.
#[cfg(target_os = "linux")]
pub mod weight_owner;

/// Pure finite-model nested path-utility research profile; no model or tool authority.
pub mod weight_path_utility;

/// Bounded continuous coefficient planning; no selection or publication authority.
#[cfg(target_os = "linux")]
pub mod weight_least_squares;

/// Independent evidence and strict controls can veto research proposals; no implicit authority.
#[cfg(target_os = "linux")]
pub mod weight_quality;

/// Reconstruct historical raw probabilities, mean-Q actions and paired utility evidence.
#[cfg(target_os = "linux")]
pub mod weight_quality_rows;
