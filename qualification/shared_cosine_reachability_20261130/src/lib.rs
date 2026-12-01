// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact finite-F32 rank evidence and a conditional shared-cosine family refusal.
//!
//! This pure kernel does not authenticate a checkpoint, infer edit authority,
//! evaluate a model, write weights, or prove failure of unrestricted editing.

pub type Result<T> = std::result::Result<T, String>;
pub const PRIME: u64 = 1_000_000_007;
pub const MAX_ROWS: usize = 8192;
pub const MAX_COLUMNS: usize = 512;
pub const MAX_SCALAR_WORK: usize = 250_000_000;

/// A nonzero minor certifies a rational-rank lower bound, not an upper bound.
/// Only full column rank certifies the zero rational right nullspace here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankCertificate {
	pub rows: usize,
	pub columns: usize,
	pub field_rank: usize,
	pub minor_rows_in_order: Vec<usize>,
	pub minor_columns: Vec<usize>,
	pub minor_determinant_mod_prime: u64,
	/// Row-major [columns, columns-field_rank] basis over F_PRIME only.
	pub right_nullspace_mod_prime: Vec<u64>,
}

impl RankCertificate {
	pub fn certifies_full_column_rank(&self) -> bool {
		self.field_rank == self.columns && self.minor_determinant_mod_prime != 0
	}

	pub fn field_nullity(&self) -> usize {
		self.columns - self.field_rank
	}
}

/// These are properties of a proposed edit family supplied by its owner.
/// This kernel does not claim that any actual candidate satisfies them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditFamily {
	pub shared_linear_projection: bool,
	pub same_text_classes: bool,
	pub fixed_all_query_norms: bool,
	pub fixed_text_norms: bool,
	pub exact_retention_distribution: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyDecision {
	/// Under the declared family, no target class margin can change.
	BlockedByRetentionSpan,
	/// No rejection theorem applies; this is not permission to adopt an edit.
	Unresolved,
}

/// If retained feature rows span the entire input, exact retained softmax
/// preservation and fixed all-query/text norms force every target margin to
/// remain unchanged. The conclusion is conditional on the declared family.
pub fn assess_family(certificate: &RankCertificate, family: EditFamily) -> FamilyDecision {
	if certificate.certifies_full_column_rank()
		&& family.shared_linear_projection
		&& family.same_text_classes
		&& family.fixed_all_query_norms
		&& family.fixed_text_norms
		&& family.exact_retention_distribution
	{
		FamilyDecision::BlockedByRetentionSpan
	} else {
		FamilyDecision::Unresolved
	}
}

fn modular_power(mut base: u64, mut exponent: u64) -> u64 {
	let mut result = 1;
	while exponent != 0 {
		if exponent & 1 != 0 {
			result = result * base % PRIME;
		}
		base = base * base % PRIME;
		exponent >>= 1;
	}
	result
}

fn powers_of_two() -> [u64; 254] {
	let mut powers = [0; 254];
	powers[0] = modular_power(PRIME.div_ceil(2), 149);
	for i in 1..powers.len() {
		powers[i] = 2 * powers[i - 1] % PRIME;
	}
	powers
}

fn dyadic_to_field(word: u32, powers: &[u64; 254]) -> Result<u64> {
	let exponent = (word >> 23) & 255;
	if exponent == 255 {
		return Err("nonfinite F32 input refused before elimination".into());
	}
	let fraction = word & 0x7f_ffff;
	let (mantissa, power_index) = if exponent == 0 {
		(u64::from(fraction), 0)
	} else {
		(u64::from(fraction | (1 << 23)), (exponent - 1) as usize)
	};
	let value = mantissa * powers[power_index] % PRIME;
	Ok(if word >> 31 != 0 && value != 0 {
		PRIME - value
	} else {
		value
	})
}

fn shape(rows: usize, columns: usize) -> Result<usize> {
	if !(1..=MAX_ROWS).contains(&rows) || !(1..=MAX_COLUMNS).contains(&columns) {
		return Err("matrix dimensions outside bounded rank profile".into());
	}
	let elements = rows.checked_mul(columns).ok_or("matrix extent overflow")?;
	let work = elements
		.checked_mul(rows.min(columns))
		.ok_or("rank work estimate overflow")?;
	if work > MAX_SCALAR_WORK {
		return Err("rank work budget exceeded".into());
	}
	Ok(elements)
}

/// Interpret row-major bytes as exact little-endian finite F32 values.
/// No floating-point arithmetic, tolerance, or numerical SVD is used.
pub fn rank_f32_le(rows: usize, columns: usize, bytes: &[u8]) -> Result<RankCertificate> {
	let elements = shape(rows, columns)?;
	if bytes.len() != elements.checked_mul(4).ok_or("byte extent overflow")? {
		return Err("F32 payload length differs from exact shape".into());
	}
	let powers = powers_of_two();
	let mut values = Vec::with_capacity(elements);
	for chunk in bytes.chunks_exact(4) {
		let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
		values.push(dyadic_to_field(word, &powers)?);
	}
	// Every word is validated before a full-rank early exit can occur.
	eliminate(rows, columns, values)
}

fn eliminate(rows: usize, columns: usize, mut values: Vec<u64>) -> Result<RankCertificate> {
	let mut row_order: Vec<usize> = (0..rows).collect();
	let mut minor_columns = Vec::with_capacity(rows.min(columns));
	let mut rank = 0;
	let mut determinant = 1;
	for column in 0..columns {
		let pivot = (rank..rows).find(|&row| values[row * columns + column] != 0);
		let Some(pivot) = pivot else {
			continue;
		};
		if pivot != rank {
			for j in 0..columns {
				values.swap(rank * columns + j, pivot * columns + j);
			}
			row_order.swap(rank, pivot);
		}
		let diagonal = values[rank * columns + column];
		determinant = determinant * diagonal % PRIME;
		let inverse = modular_power(diagonal, PRIME - 2);
		for row in rank + 1..rows {
			let factor = values[row * columns + column] * inverse % PRIME;
			if factor == 0 {
				continue;
			}
			for j in column..columns {
				let product = factor * values[rank * columns + j] % PRIME;
				let cell = &mut values[row * columns + j];
				*cell = (*cell + PRIME - product) % PRIME;
			}
		}
		minor_columns.push(column);
		rank += 1;
		if rank == rows.min(columns) {
			break;
		}
	}
	let free: Vec<usize> = (0..columns)
		.filter(|column| !minor_columns.contains(column))
		.collect();
	let nullity = free.len();
	let mut nullspace = vec![0; columns * nullity];
	for (basis, &column) in free.iter().enumerate() {
		nullspace[column * nullity + basis] = 1;
		for row in (0..rank).rev() {
			let pivot_column = minor_columns[row];
			let mut sum = 0;
			for j in pivot_column + 1..columns {
				let term = values[row * columns + j] * nullspace[j * nullity + basis];
				sum = (sum + term % PRIME) % PRIME;
			}
			let inverse = modular_power(values[row * columns + pivot_column], PRIME - 2);
			nullspace[pivot_column * nullity + basis] = (PRIME - sum) * inverse % PRIME;
		}
	}
	Ok(RankCertificate {
		rows,
		columns,
		field_rank: rank,
		minor_rows_in_order: row_order[..rank].to_vec(),
		minor_columns,
		minor_determinant_mod_prime: determinant,
		right_nullspace_mod_prime: nullspace,
	})
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;
