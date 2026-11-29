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
//! Bind one original head to opaque source graphs and derive all scalar carries.
use crate::arithmetic::{carry48, from_key, radius, scalar};
use crate::{sha, Action, Dyadic, Program, Work, World, PROFILE};
use anyhow::{ensure, Context, Result};
use hepta_renewal_exact_envelope_research::{
	complete_graph::{CompleteGraph, GRAPH_PROFILE},
	exact_envelope::ExactEnvelope,
};
use serde_json::{json, Value};

fn head(raw: &[u8], work: &mut Work) -> Result<Vec<f64>> {
	work.add("checkpoint_bytes_hashed_and_parsed", raw.len() as u64)?;
	ensure!(raw.len() <= 1024 * 1024, "known checkpoint byte cap");
	let value: Value = serde_json::from_slice(raw)?;
	let rows = value["network"]["w2"]
		.as_array()
		.context("known network.w2")?;
	let biases = value["network"]["b2"]
		.as_array()
		.context("known network.b2")?;
	ensure!(rows.len() == 4 && biases.len() == 4, "known four head rows");
	let mut head = Vec::with_capacity(196);
	for (row, bias) in rows.iter().zip(biases) {
		let row = row.as_array().context("known head row")?;
		ensure!(row.len() == 48, "known head width");
		for item in row.iter().chain(std::iter::once(bias)) {
			let value = item.as_f64().context("known head F64")?;
			ensure!(value.is_finite(), "finite known head");
			head.push(value);
		}
	}
	Ok(head)
}

pub fn derive<'a>(
	pairs: &[(&'a CompleteGraph, &'a ExactEnvelope)],
	original_checkpoint_json: &[u8],
	action: Action,
	weights: &[f64],
	work: &mut Work,
) -> Result<Program<'a>> {
	work.add("derive_attempted", 1)?;
	ensure!(
		!pairs.is_empty() && pairs.len() <= 32 && weights.len() == pairs.len(),
		"fixed source cohort size"
	);
	ensure!(
		weights.iter().all(|x| x.is_finite() && *x >= 0.) && weights.iter().any(|x| *x > 0.),
		"nonnegative represented objective"
	);
	let total = pairs.iter().try_fold(0usize, |sum, (graph, _)| {
		sum.checked_add(graph.nodes().len())
			.context("cohort node overflow")
	})?;
	ensure!(total > 0 && total <= 20_000, "complete cohort node cap");
	ensure!(
		original_checkpoint_json.len() <= 1024 * 1024,
		"source byte cap"
	);
	let checkpoint_sha256 = sha(original_checkpoint_json);
	let first = pairs[0].0.identity();
	ensure!(
		first.profile == GRAPH_PROFILE && checkpoint_sha256 == first.checkpoint_sha256,
		"original source checkpoint binding"
	);
	let head = head(original_checkpoint_json, work)?;
	let bytes: Vec<u8> = head.iter().flat_map(|x| x.to_le_bytes()).collect();
	let head_sha256 = sha(&bytes);
	ensure!(
		head_sha256 == first.head_f64_le_sha256,
		"complete196 head-word binding"
	);
	let action = action as u8;
	let span = radius(&head[..147], action, work)?;
	let selected_row = (action as usize - 1) * 49;
	let mut worlds = Vec::with_capacity(pairs.len());
	let mut evidence = Vec::with_capacity(pairs.len());
	for ((graph, envelope), weight) in pairs.iter().zip(weights) {
		work.check()?;
		let identity = graph.identity();
		let exact = envelope.identity();
		ensure!(
			identity.profile == GRAPH_PROFILE
				&& identity.checkpoint_sha256 == checkpoint_sha256
				&& identity.head_f64_le_sha256 == head_sha256
				&& identity.source_sha256 == first.source_sha256
				&& identity.score_arithmetic == first.score_arithmetic
				&& identity.encoder_arithmetic == first.encoder_arithmetic,
			"cohort original graph profile binding"
		);
		ensure!(
			exact.graph_content_sha256 == identity.content_sha256
				&& exact.graph_source_sha256 == identity.source_sha256
				&& exact.checkpoint_sha256 == checkpoint_sha256
				&& exact.public_sha256 == identity.public_sha256
				&& exact.exact_values_for_represented_graph
				&& envelope.nodes().len() == graph.nodes().len(),
			"typed envelope-to-source binding"
		);
		let mut carries = Vec::with_capacity(graph.nodes().len());
		let mut rivals = Vec::with_capacity(graph.nodes().len());
		for node in graph.nodes() {
			work.check()?;
			ensure!(
				node.network_scores.iter().all(|x| x.is_finite())
					&& node.hidden.iter().all(|x| x.is_finite()),
				"finite derived source row"
			);
			let carry = carry48(&head[selected_row..selected_row + 48], &node.hidden, work)?;
			ensure!(
				scalar(carry, from_key(span.center)?, work)?.to_bits()
					== node.network_scores[action as usize].to_bits(),
				"source carry baseline word differs"
			);
			let mut rival: Option<usize> = None;
			for (a, is_legal) in node.legal.iter().enumerate() {
				if a != action as usize
					&& *is_legal && rival
					.is_none_or(|old| node.network_scores[a] > node.network_scores[old])
				{
					rival = Some(a);
				}
			}
			rivals.push(rival.context("unedited legal rival")? as u8);
			carries.push(carry);
			work.add("source_rows_derived", 1)?;
		}
		let carry_bytes: Vec<u8> = carries.iter().flat_map(|x| x.to_le_bytes()).collect();
		evidence.push(json!({
			"graph_content": identity.content_sha256, "graph_source": identity.source_sha256,
			"public": identity.public_sha256, "envelope": exact.exact_proof_content_sha256,
			"envelope_source": exact.source_sha256, "carry_sha256": sha(&carry_bytes),
			"objective_weight_word": weight.to_bits()
		}));
		worlds.push(World {
			graph,
			envelope,
			carries,
			rivals,
			weight: Dyadic::from_f64(*weight, work)?,
		});
	}
	let program_sha256 = sha(&serde_json::to_vec(&(
		PROFILE,
		&checkpoint_sha256,
		&head_sha256,
		action,
		&span,
		&evidence,
	))?);
	work.add("derive_completed", 1)?;
	Ok(Program {
		worlds,
		action,
		span,
		checkpoint_sha256,
		head_sha256,
		program_sha256,
		original_head_words: head.iter().map(|x| x.to_bits()).collect(),
	})
}
