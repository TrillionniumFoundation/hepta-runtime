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

//! Exact values of authenticated policies on the admitted stored six-tick DAG.
//!
//! This crate does not perform neural inference, authenticate external files,
//! establish statistical generalization, or modify a checkpoint.
pub mod certificate;
mod graph;
pub mod integer;
pub mod wire;

pub use graph::{
	decode_word, validate_bump_words, BumpFloorCompilation, BumpFloorWork, Dyadic, Edge,
	ExactValue, GpiCompilation, GpiPolicySource, GpiWork, Graph, Maximum, Node, SafeImprovement,
	SafeImprovementWork, SafePathStep, SafeTarget, MAX_POLICIES, MAX_STATES,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
	Invalid(&'static str),
	Overflow,
}

impl std::fmt::Display for Error {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Invalid(reason) => write!(f, "invalid input: {reason}"),
			Self::Overflow => write!(f, "checked integer overflow"),
		}
	}
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
#[path = "certificate_tests.rs"]
mod certificate_tests;
pub mod dual_wire;
