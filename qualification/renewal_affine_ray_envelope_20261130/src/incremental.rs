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
//! Conditional incremental replay of an already authenticated ordered upper DP.
//! Caller-supplied graph and parent values never create source or quality authority.
use crate::Work;
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::collections::{BTreeSet, BinaryHeap};

pub const INCREMENTAL_PROFILE: &str = "hepta.renewal.ordered-incremental-dp.v1";
pub const MAX_DP_NODES: usize = 20_000;
pub const MAX_DP_EDGES: usize = 200_000;

#[derive(Clone, Debug)]
pub struct OrderedEdge {
    pub probability: f64,
    pub after: usize,
    pub fee: f64,
}
#[derive(Clone, Debug)]
pub struct OrderedGraph {
    pub order: Vec<usize>,
    pub initial: usize,
    pub legal: Vec<u8>,
    pub terminal: Vec<[f64; 6]>,
    pub edges: Vec<[Vec<OrderedEdge>; 3]>,
}
#[derive(Debug, Serialize)]
pub struct IncrementalAttempt {
    profile: &'static str,
    complete: bool,
    state_may_be_partial: bool,
    mask_changes: Vec<(usize, u8, u8)>,
    value_changes: Vec<(usize, String, String)>,
    touched_nodes: usize,
    recomputed_nodes: usize,
    initial_word: Option<String>,
    error: Option<String>,
    source_authenticated: bool,
    initial_parent_dp_authenticated: bool,
    numeric_environment_authenticated: bool,
    shared_head_feasibility: bool,
    quality_verified: bool,
    promotion: bool,
}
impl IncrementalAttempt {
    fn new() -> Self {
        Self {
            profile: INCREMENTAL_PROFILE,
            complete: false,
            state_may_be_partial: false,
            mask_changes: Vec::new(),
            value_changes: Vec::new(),
            touched_nodes: 0,
            recomputed_nodes: 0,
            initial_word: None,
            error: None,
            source_authenticated: false,
            initial_parent_dp_authenticated: false,
            numeric_environment_authenticated: false,
            shared_head_feasibility: false,
            quality_verified: false,
            promotion: false,
        }
    }
    pub fn is_complete(&self) -> bool { self.complete }
    pub fn recomputed_nodes(&self) -> usize { self.recomputed_nodes }
    pub fn changed_words(&self) -> usize { self.value_changes.len() }
}

fn valid_mask(value: u8, legal: u8) -> Result<()> {
    ensure!(value != 0 && value & !0x3f == 0 && value & !legal == 0,
        "nonempty six-bit subset of legal actions");
    Ok(())
}
fn complete(work: &mut Work, name: &'static str) -> Result<()> {
    work.check()?;
    let value = work.count(name).checked_add(1).context("work overflow")?;
    work.counts.insert(name, value);
    Ok(())
}
fn action_value(
    graph: &OrderedGraph,
    node: usize,
    action: usize,
    values: &[f64],
    work: &mut Work,
    budget: &mut impl FnMut() -> Result<()>,
) -> Result<f64> {
    work.add("ordered_action_values_attempted")?;
    budget()?;
    let mut value = if matches!(action, 0 | 4 | 5) {
        graph.terminal[node][action]
    } else { 0.0 };
    if matches!(action, 1..=3) {
        for edge in &graph.edges[node][action - 1] {
            if edge.probability == 0.0 {
                work.add("ordered_zero_edges_skipped")?;
                continue;
            }
            work.add("ordered_edges_attempted")?;
            budget()?;
            // Separate ordinary operations, no mul_add or reassociation.
            let difference = values[edge.after] - edge.fee;
            let product = edge.probability * difference;
            value += product;
            work.add("ordered_subtractions_completed")?;
            work.add("ordered_products_completed")?;
            work.add("ordered_additions_completed")?;
            work.add("ordered_edges_completed")?;
            ensure!(difference.is_finite() && product.is_finite() && value.is_finite(),
                "finite ordered intermediate required");
        }
    }
    ensure!(value.is_finite(), "finite terminal or ordered result");
    complete(work, "ordered_action_values_completed")?;
    Ok(value)
}

/// The constructor validates structure, not the supplied baseline DP's correctness.
/// No model, full baseline DP, hidden vector or head is evaluated.
pub struct IncrementalEngine {
    graph: OrderedGraph,
    allowed: Vec<u8>,
    values: Vec<f64>,
    rank: Vec<usize>,
    predecessors: Vec<Vec<usize>>,
    usable: bool,
    last_attempt: Option<IncrementalAttempt>,
}
impl IncrementalEngine {
    pub fn new(
        graph: OrderedGraph,
        allowed: Vec<u8>,
        parent_values: Vec<f64>,
        work: &mut Work,
        budget: &mut impl FnMut() -> Result<()>,
    ) -> Result<Self> {
        work.add("incremental_graph_validation_attempts")?;
        budget()?;
        let n = graph.order.len();
        ensure!((1..=MAX_DP_NODES).contains(&n) && graph.initial < n,
            "bounded nonempty graph and initial index");
        ensure!(graph.legal.len() == n && graph.terminal.len() == n
            && graph.edges.len() == n && allowed.len() == n && parent_values.len() == n,
            "complete graph, mask and baseline arrays");
        let mut rank = vec![usize::MAX; n];
        for (position, &node) in graph.order.iter().enumerate() {
            ensure!(node < n && rank[node] == usize::MAX, "complete topological permutation");
            rank[node] = position;
        }
        let mut predecessors = vec![BTreeSet::new(); n];
        let mut edge_count = 0_usize;
        for node in 0..n {
            budget()?;
            valid_mask(graph.legal[node], 0x3f)?;
            valid_mask(allowed[node], graph.legal[node])?;
            ensure!(parent_values[node].is_finite()
                && graph.terminal[node].iter().all(|x| x.is_finite()),
                "finite binary64 terminal and baseline words");
            for (slot, edges) in graph.edges[node].iter().enumerate() {
                for edge in edges {
                    budget()?;
                    work.add("incremental_graph_edges_attempted")?;
                    edge_count += 1;
                    ensure!(edge_count <= MAX_DP_EDGES, "stored edge cap");
                    ensure!(edge.probability.is_finite() && edge.probability >= 0.0
                        && edge.fee.is_finite() && edge.after < n
                        && rank[edge.after] > rank[node],
                        "finite nonnegative probability and strictly forward edge");
                    if graph.legal[node] & (1 << (slot + 1)) != 0 && edge.probability != 0.0 {
                        predecessors[edge.after].insert(node);
                        work.add("incremental_legal_nonzero_edges_indexed")?;
                    }
                }
            }
        }
        budget()?;
        complete(work, "incremental_graph_validations_completed")?;
        Ok(Self {
            graph, allowed, values: parent_values, rank,
            predecessors: predecessors.into_iter().map(|row| row.into_iter().collect()).collect(),
            usable: true, last_attempt: None,
        })
    }
    pub fn usable(&self) -> bool { self.usable }
    pub fn last_attempt(&self) -> Option<&IncrementalAttempt> { self.last_attempt.as_ref() }
    pub fn values(&self) -> Result<&[f64]> {
        ensure!(self.usable, "partial or refused engine cannot certify another state");
        Ok(&self.values)
    }
    pub fn allowed(&self) -> Result<&[u8]> {
        ensure!(self.usable, "partial or refused engine cannot certify another state");
        Ok(&self.allowed)
    }
    pub fn initial_value(&self) -> Result<f64> {
        Ok(self.values()?[self.graph.initial])
    }

    pub fn apply(
        &mut self,
        changes: &[(usize, u8)],
        work: &mut Work,
        budget: &mut impl FnMut() -> Result<()>,
    ) -> Result<&IncrementalAttempt> {
        ensure!(self.usable, "partial or refused engine cannot accept another update");
        let mut record = IncrementalAttempt::new();
        let staged = (|| -> Result<Vec<(usize, u8)>> {
            work.add("incremental_apply_attempts")?;
            budget()?;
            ensure!(changes.len() <= self.allowed.len(), "bounded simultaneous changes");
            let mut seen = BTreeSet::new();
            let mut staged = Vec::new();
            for &(node, mask) in changes {
                budget()?;
                ensure!(node < self.allowed.len() && seen.insert(node), "unique bounded changed node");
                valid_mask(mask, self.graph.legal[node])?;
                if mask != self.allowed[node] { staged.push((node, mask)); }
            }
            budget()?;
            Ok(staged)
        })();
        let staged = match staged {
            Ok(value) => value,
            Err(error) => {
                record.error = Some(error.to_string());
                self.last_attempt = Some(record);
                return Err(error);
            }
        };
        self.usable = false;
        record.state_may_be_partial = true;
        let result = (|| -> Result<()> {
            let n = self.allowed.len();
            let mut queue = BinaryHeap::new();
            let mut queued = vec![false; n];
            let mut processed = vec![false; n];
            for &(node, mask) in &staged {
                record.mask_changes.push((node, self.allowed[node], mask));
                self.allowed[node] = mask;
                work.add("incremental_mask_updates_completed")?;
            }
            for &(node, _) in &staged {
                queue.push((self.rank[node], node));
                queued[node] = true;
                record.touched_nodes += 1;
                work.add("incremental_queue_pushes_completed")?;
            }
            while let Some((_, node)) = queue.pop() {
                budget()?;
                queued[node] = false;
                ensure!(!processed[node], "each node recomputed at most once");
                work.add("incremental_nodes_recompute_attempts")?;
                let mut best: Option<f64> = None;
                for action in 0..6 {
                    if self.allowed[node] & (1 << action) == 0 { continue; }
                    let candidate = action_value(&self.graph, node, action, &self.values, work, budget)?;
                    // Ascending action order + strict greater preserves the lowest-action tie,
                    // including an existing -0 against a later +0.
                    if best.is_none_or(|old| candidate > old) { best = Some(candidate); }
                }
                let value = best.context("validated nonempty mask")?;
                record.recomputed_nodes += 1;
                processed[node] = true;
                work.add("incremental_nodes_recomputed")?;
                let previous = self.values[node];
                if previous.to_bits() != value.to_bits() {
                    self.values[node] = value;
                    record.value_changes.push((node, crate::word_hex(previous), crate::word_hex(value)));
                    work.add("incremental_value_words_changed")?;
                    for &predecessor in &self.predecessors[node] {
                        budget()?;
                        ensure!(!processed[predecessor], "forward-order incremental invariant");
                        if !queued[predecessor] {
                            queue.push((self.rank[predecessor], predecessor));
                            queued[predecessor] = true;
                            record.touched_nodes += 1;
                            work.add("incremental_queue_pushes_completed")?;
                        }
                    }
                }
            }
            budget()?;
            complete(work, "incremental_apply_completed")?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                record.complete = true;
                record.state_may_be_partial = false;
                record.initial_word = Some(crate::word_hex(self.values[self.graph.initial]));
                self.usable = true;
                self.last_attempt = Some(record);
                Ok(self.last_attempt.as_ref().expect("just installed"))
            }
            Err(error) => {
                record.error = Some(error.to_string());
                self.last_attempt = Some(record);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
#[path = "incremental_tests.rs"]
mod tests;
