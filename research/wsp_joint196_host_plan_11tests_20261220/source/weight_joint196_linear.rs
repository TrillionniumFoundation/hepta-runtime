// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact represented-number Q147 linear margins, in bounded host Rust batches.
//! This is a checker, not a solver or a HIA kernel. It does not establish the
//! provenance of rows or policy/value monotonicity without external bindings.
use anyhow::{bail, Context, Result};
use num_bigint::{BigInt, BigUint, Sign};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_ROWS: usize = 256;
const Q_WORDS: usize = 147;
const GRID_SHIFT: usize = 1074;
const PRODUCT_SHIFT: usize = 2148;
fn sha(b:&[u8])->String {
    Sha256::digest(b).iter().map(|x|format!("{x:02x}")).collect()
}
fn word(text:&str)->Result<u64> {
    if text.len()!=16 {bail!("exact eight-byte little-endian word required");}
    let mut bytes=[0u8;8];
    for (i,pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let digit=|x|match x {
            b'0'..=b'9'=>Ok(x-b'0'),b'a'..=b'f'=>Ok(x-b'a'+10),
            _=>bail!("lowercase hexadecimal word required"),
        };
        bytes[i]=digit(pair[0])?*16+digit(pair[1])?;
    }
    Ok(u64::from_le_bytes(bytes))
}
fn units(word:u64)->Result<BigInt> {
    let exponent=((word>>52)&2047) as usize;
    if exponent==2047 {bail!("finite binary64 coefficient/parameter required");}
    let fraction=word&((1u64<<52)-1);
    let magnitude=if exponent==0 {BigUint::from(fraction)}
        else {BigUint::from(fraction|(1u64<<52))<<(exponent-1)};
    Ok(BigInt::from_biguint(if word>>63==0 {Sign::Plus}else{Sign::Minus},magnitude))
}
fn integer(s:&str,signed:bool)->Result<BigInt> {
    let digits=if signed {s.strip_prefix('-').unwrap_or(s)}else{s};
    if digits.is_empty()||digits.len()>2048
        ||!digits.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x)){
        bail!("bounded canonical hexadecimal integer required");
    }
    let n=BigInt::parse_bytes(s.as_bytes(),16).context("exact integer")?;
    if n.to_str_radix(16)!=s {bail!("noncanonical hexadecimal integer");}
    Ok(n)
}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub struct Term {pub q_index:usize,pub coefficient_le_hex:String}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinearRow {
    pub row_id:String,
    pub terms:Vec<Term>,
    /// Exactly represented rational RHS. No decimal/F64 round trip.
    pub rhs_numerator_hex:String,
    pub rhs_denominator_hex:String,
    /// Strict comparisons remain strict at exact zero (first-legal tie rule).
    pub strict:bool,
}
#[derive(Debug,Serialize)]
pub struct Margin {
    pub row_id:String,
    pub passed:bool,
    /// Residual = numerator / (rhs_denominator * 2^2148).
    pub residual_numerator_hex:String,
    pub rhs_denominator_hex:String,
    pub product_grid_denominator_power_of_two:usize,
}
#[derive(Debug,Serialize)]
pub struct BatchReceipt {
    pub schema:&'static str,
    pub q_words_sha256:String,
    pub input_rows_sha256:String,
    pub rows:Vec<Margin>,
    pub passed:bool,
    pub scope:&'static str,
    pub whole_design_coverage_checked:bool,
    pub optimizer_calls:u64,
    pub native_HIA_calls:u64,
}
pub fn verify_batch(q:&[u64],rows:&[LinearRow])->Result<BatchReceipt> {
    if q.len()!=Q_WORDS||rows.is_empty()||rows.len()>MAX_ROWS {
        bail!("complete Q147 and 1..256 rows per batch required");
    }
    let words=q.iter().map(|w|units(*w)).collect::<Result<Vec<_>>>()?;
    let mut ids=std::collections::BTreeSet::new();
    let mut result=Vec::with_capacity(rows.len());
    for row in rows {
        if row.row_id.len()!=64
            ||!row.row_id.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))
            ||!ids.insert(&row.row_id)||row.terms.len()>Q_WORDS {
            bail!("unique SHA row identities and bounded sparse row required");
        }
        let numerator=integer(&row.rhs_numerator_hex,true)?;
        let denominator=integer(&row.rhs_denominator_hex,false)?;
        if denominator<=BigInt::from(0u8) {bail!("positive exact RHS denominator required");}
        let mut sum=BigInt::from(0u8);
        let mut last=None;
        for term in &row.terms {
            if term.q_index>=Q_WORDS||last.is_some_and(|i|i>=term.q_index) {
                bail!("ordered unique Q-only coordinates required");
            }
            last=Some(term.q_index);
            sum+=units(word(&term.coefficient_le_hex)?)?*&words[term.q_index];
        }
        // A finite binary64 grid integer has at most 2098 magnitude bits.
        // At most147 products add fewer than8 bits: 4224 is conservative.
        if sum.magnitude().bits()>4224 {bail!("proven exact dot envelope exceeded");}
        let residual=sum*&denominator-(numerator<<PRODUCT_SHIFT);
        let zero=BigInt::from(0u8);
        result.push(Margin {row_id:row.row_id.clone(),
            passed:if row.strict {residual>zero}else{residual>=zero},
            residual_numerator_hex:residual.to_str_radix(16),
            rhs_denominator_hex:row.rhs_denominator_hex.clone(),
            product_grid_denominator_power_of_two:PRODUCT_SHIFT,
        });
    }
    let raw=q.iter().flat_map(|w|w.to_le_bytes()).collect::<Vec<_>>();
    Ok(BatchReceipt {schema:"hepta.weight.joint196.exact-linear-batch.v1",
        q_words_sha256:sha(&raw),input_rows_sha256:sha(&serde_json::to_vec(rows)?),
        passed:result.iter().all(|r|r.passed),rows:result,
        scope:"exact rational interpretation of the supplied finite binary64 coefficients and parameters",
        whole_design_coverage_checked:false,optimizer_calls:0,native_HIA_calls:0})
}
#[cfg(test)]
mod tests {
    use super::*;
    fn row(terms:&[(usize,f64)],rhs:&str,den:&str,strict:bool)->LinearRow {
        LinearRow {row_id:"a".repeat(64),
            terms:terms.iter().map(|(q_index,v)|Term {q_index:*q_index,
                coefficient_le_hex:v.to_bits().to_le_bytes().iter().map(|b|format!("{b:02x}")).collect()}).collect(),
            rhs_numerator_hex:rhs.into(),rhs_denominator_hex:den.into(),strict}
    }
    #[test]
    fn joint196_exact_margin_survives_f64_cancellation() {
        let mut q=vec![0u64;147];q[0]=(2f64.powi(53)).to_bits();q[1]=1f64.to_bits();q[2]=(-2f64.powi(53)).to_bits();
        let out=verify_batch(&q,&[row(&[(0,1.0),(1,1.0),(2,1.0)],"1","1",false)]).unwrap();
        assert!(out.passed);assert_eq!(out.rows[0].residual_numerator_hex,"0");
        assert!(!verify_batch(&q,&[row(&[(0,1.0),(1,1.0),(2,1.0)],"1","1",true)]).unwrap().passed);
    }
    #[test]
    fn joint196_exact_margin_preserves_subnormal_and_rational_rhs() {
        let mut q=vec![0u64;147];q[0]=1;
        let out=verify_batch(&q,&[row(&[(0,1.0)],"0","1",true)]).unwrap();
        assert!(out.passed);
        assert_eq!(BigInt::parse_bytes(out.rows[0].residual_numerator_hex.as_bytes(),16).unwrap(),BigInt::from(1u8)<<GRID_SHIFT);
        q[0]=0.25f64.to_bits();
        assert!(!verify_batch(&q,&[row(&[(0,1.0)],"1","3",false)]).unwrap().passed);
    }
    #[test]
    fn joint196_exact_constant_tie_and_invalid_coordinates() {
        let q=vec![0u64;147];
        assert!(verify_batch(&q,&[row(&[],"0","1",false)]).unwrap().passed);
        assert!(!verify_batch(&q,&[row(&[],"0","1",true)]).unwrap().passed);
        assert!(!verify_batch(&q,&[row(&[],"1","1",false)]).unwrap().passed);
        assert!(verify_batch(&q,&[row(&[(147,1.0)],"0","1",false)]).is_err());
        assert!(verify_batch(&q,&[row(&[(0,1.0),(0,1.0)],"0","1",false)]).is_err());
        assert!(verify_batch(&q,&[row(&[],"0","0",false)]).is_err());
    }
}

