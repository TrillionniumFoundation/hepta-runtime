// Licensed under the Apache License, Version 2.0.
//! Offline, prelinked HIA calibration transactions for the eight F32 control fields.
//! No paths, model replacement, caller callbacks, service registration or order API.
#![forbid(unsafe_op_in_unsafe_fn)]
#[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_endian = "little")))]
compile_error!("The frozen HIA ABI is Linux x86-64 little endian");
#[cfg(runtime_host)]
use hepta_runtime::mcp::weight_program as wp;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub type Id = [u8; 32];
pub type Payload = [u8; 32];
type Status<T> = Result<T, &'static str>;
const C: i64 = 1 << 20;
const L: i64 = 1 << 14;
const Q: i64 = 1 << 32;
const MISS: i64 = -(1 << 62);
const TAG: i64 = 1602001;
fn check(ok: bool, why: &'static str) -> Status<()> {
    if ok { Ok(()) } else { Err(why) }
}

#[cfg(runtime_host)]
pub fn digest(x: &[u8]) -> Id {
    wp::digest(x)
}
#[cfg(not(runtime_host))]
pub fn digest(x: &[u8]) -> Id {
    #[link(name = "crypto")]
    unsafe extern "C" {
        fn SHA256(data: *const u8, n: usize, out: *mut u8) -> *mut u8;
    }
    let mut out = [0; 32];
    // SAFETY: input is valid for x.len() bytes and output is a separate SHA-256 buffer.
    let r = unsafe { SHA256(x.as_ptr(), x.len(), out.as_mut_ptr()) };
    assert_eq!(r, out.as_mut_ptr());
    out
}

type Kernel = unsafe extern "C" fn(*const u8, u64, *mut u8, u64) -> u64;
macro_rules! kernel {
    ($lib:literal,$name:ident) => {
        #[link(name=$lib)]
        unsafe extern "C" {
            fn $name(x: *const u8, n: u64, z: *mut u8, m: u64) -> u64;
        }
    };
}
kernel!("wsp16_patch", patch);
kernel!("wsp16_cuts", cuts);
kernel!("wsp16_action", action);
kernel!("wsp16_settle", settle);
kernel!("wsp16_risk", risk);
kernel!("wsp16_choose16", choose16);
kernel!("wsp16_witness", witness);

/// Signed premises use `h` for a required strict exercise and `-h` for a required WAIT.
/// The host must establish that every premise describes its own frozen observations.
pub fn verify_impossibility(rows: &[(bool, i64, [i64; 8])]) -> Status<[i64; 8]> {
    check((1..=16).contains(&rows.len()), "certificate shape")?;
    let mut packed = Vec::with_capacity(rows.len() * 10);
    let mut reference = [0i128; 8];
    let mut mass = 0i128;
    for &(strict, weight, coefficients) in rows {
        check((1..=(1i64 << 31) - 1).contains(&weight), "multiplier range")?;
        packed.extend([i64::from(strict), weight]);
        packed.extend(coefficients);
        if strict {
            mass += i128::from(weight);
        }
        for (r, x) in reference.iter_mut().zip(coefficients) {
            *r += i128::from(weight) * i128::from(x);
        }
    }
    let mut out = [0; 9];
    invoke(witness, &packed, &mut out)?;
    check(
        mass > 0
            && mass == i128::from(out[8])
            && reference
                .iter()
                .zip(out)
                .all(|(v, x)| *v <= 0 && *v == i128::from(x)),
        "invalid contradiction",
    )?;
    Ok(std::array::from_fn(|i| out[i]))
}

fn invoke(f: Kernel, x: &[i64], z: &mut [i64]) -> Status<()> {
    let (n, m) = (std::mem::size_of_val(x), std::mem::size_of_val(z));
    check(n <= 1 << 20 && m <= 1 << 20, "kernel buffer limit")?;
    // SAFETY: the two Rust slices are disjoint, fully initialized and live throughout the call.
    let r = unsafe { f(x.as_ptr().cast(), n as u64, z.as_mut_ptr().cast(), m as u64) };
    check(r == 0, "native rejection")
}

fn encode(w: [i64; 8]) -> Status<Payload> {
    check(
        w.iter().all(|x| (0..=C).contains(x)) && w.iter().sum::<i64>() == C,
        "invalid simplex",
    )?;
    let mut bytes = [0; 32];
    for (dst, x) in bytes.chunks_exact_mut(4).zip(w) {
        dst.copy_from_slice(&((x as f32) / (C as f32)).to_le_bytes());
    }
    Ok(bytes)
}
fn decode(bytes: &[u8]) -> Status<[i64; 8]> {
    check(bytes.len() == 32, "eight F32 fields expected")?;
    let mut w = [0; 8];
    for (v, src) in w.iter_mut().zip(bytes.chunks_exact(4)) {
        let f = f32::from_le_bytes(src.try_into().map_err(|_| "coordinate size")?);
        check((0.0..=1.0).contains(&f), "invalid coordinate")?;
        *v = (f * C as f32) as i64;
    }
    check(encode(w)? == bytes, "noncanonical Q20 endpoint")?;
    Ok(w)
}
/// Bind a Q20 endpoint to an exactly representable eight-word binary32 payload.
pub fn payload(w: [i64; 8]) -> Status<[u8; 32]> {
    encode(w)
}

fn replace_exact(old: &[u8], new: &[u8], shadow: &mut [u8], budget: usize) -> Status<()> {
    check(shadow == old, "stale shadow")?;
    check((1..=8).contains(&budget), "invalid budget")?;
    let (src, dst) = (decode(old)?, decode(new)?);
    let mut hdr = [0; 20];
    hdr[..8].copy_from_slice(&src);
    hdr[8..16].copy_from_slice(&dst);
    hdr[16..].copy_from_slice(&[0, L, budget as i64, 1601]);
    let mut image = src.map(|x| x * L);
    invoke(patch, &hdr, &mut image)?;
    check(image == dst.map(|x| x * L), "forward readback mismatch")?;
    let bytes = encode(image.map(|x| x / L))?;
    check(bytes == new, "F32 readback mismatch")?;
    shadow.copy_from_slice(&bytes);
    Ok(())
}

/// Wire layout is [tag,n,m,times[n],indices[m],features[2*m*21],pay[12*n*2]].
/// The SHA-256 expected by the caller must be obtained independently of the archive.
pub struct Frozen {
    id: Id,
    n: usize,
    first: i64,
    last: i64,
    days: Vec<i64>,
    indices: Vec<usize>,
    features: Vec<i64>,
    pay: Vec<i64>,
}
impl Frozen {
    pub fn parse(bytes: &[u8], expected: Id) -> Status<Self> {
        check(
            bytes.len() >= 24 && bytes.len() <= 2_000_000 && bytes.len() % 8 == 0,
            "panel size",
        )?;
        check(digest(bytes) == expected, "panel binding")?;
        let x: Vec<_> = bytes
            .chunks_exact(8)
            .map(|v| i64::from_le_bytes(v.try_into().unwrap()))
            .collect();
        check(
            x[0] == TAG
                && (4..=4092).contains(&x[1])
                && x[1] % 4 == 0
                && (1..=2048).contains(&x[2])
                && x[2] <= x[1],
            "panel shape",
        )?;
        let n = x[1] as usize;
        let m = x[2] as usize;
        check(x.len() == 3 + 25 * n + 43 * m, "panel length")?;
        let times = &x[3..3 + n];
        let mut days = Vec::new();
        for ep in times.chunks_exact(4) {
            let d = ep[0] / 86_400_000;
            check(
                (1..=10_000_000).contains(&d)
                    && ep.iter().all(|v| v / 86_400_000 == d)
                    && ep.windows(2).all(|w| w[0] < w[1]),
                "episode time order",
            )?;
            days.push(d);
        }
        let indices = &x[3 + n..3 + n + m];
        check(
            indices[0] >= 0 && indices[m - 1] < n as i64 && indices.windows(2).all(|w| w[0] < w[1]),
            "slot index",
        )?;
        let f = 3 + n + m;
        Ok(Self {
            id: expected,
            n,
            first: *times.iter().min().unwrap(),
            last: *times.iter().max().unwrap(),
            days,
            indices: indices.iter().map(|v| *v as usize).collect(),
            features: x[f..f + 42 * m].to_vec(),
            pay: x[f + 42 * m..].to_vec(),
        })
    }
    pub fn id(&self) -> Id {
        self.id
    }
}

#[derive(Clone, Debug)]
pub struct Contract {
    pub source: Id,
    pub candidate: Id,
    pub development: Id,
    pub holdout: Id,
    pub writes: usize,
    pub max_l2: f64,
    pub floor_sixteenths: u8,
    pub preserve_center: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    pub episodes: usize,
    pub branches: usize,
    pub reachable: i64,
    pub calls: i64,
    pub puts: i64,
    pub missing: [i64; 12],
    pub lower: [i64; 12],
    pub worst_cash: i64,
    pub worst_lower: i64,
    pub worst_gain: i64,
    pub retention: bool,
    pub eligible: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub original: Id,
    pub proposal: Id,
    pub restored: Id,
    pub development: Review,
    pub holdout: Option<Review>,
    pub passes_offline: bool,
}

pub struct Offline {
    policy: Contract,
    base: Payload,
    proposal: Payload,
    development: Frozen,
    holdout: Frozen,
    #[cfg(test)]
    fault: u8,
    #[cfg(test)]
    reversals: std::cell::Cell<usize>,
}
impl Offline {
    pub fn bind(
        policy: Contract,
        base: Payload,
        proposal: Payload,
        development: Frozen,
        holdout: Frozen,
    ) -> Status<Self> {
        let a = decode(&base)?;
        let b = decode(&proposal)?;
        check(
            policy.source == digest(&base)
                && policy.candidate == digest(&proposal)
                && base != proposal,
            "weight binding",
        )?;
        check(
            policy.development == development.id
                && policy.holdout == holdout.id
                && development.id != holdout.id
                && development.last < holdout.first,
            "evidence chronology",
        )?;
        let changed = a.iter().zip(b).filter(|(x, y)| **x != *y).count();
        check(
            (1..=8).contains(&policy.writes)
                && changed <= policy.writes
                && policy.floor_sixteenths <= 16,
            "contract limits",
        )?;
        let energy = a
            .iter()
            .zip(b)
            .map(|(x, y)| ((*x - y) as f64 / C as f64).powi(2))
            .sum::<f64>();
        check(
            policy.max_l2.is_finite() && energy.sqrt() <= policy.max_l2,
            "L2 budget",
        )?;
        Ok(Self {
            policy,
            base,
            proposal,
            development,
            holdout,
            #[cfg(test)]
            fault: 0,
            #[cfg(test)]
            reversals: std::cell::Cell::new(0),
        })
    }
    fn retention(&self, w: [i64; 8]) -> Status<bool> {
        let a = decode(&self.base)?;
        let supported = a
            .iter()
            .zip(w)
            .all(|(b, x)| 16 * x >= i64::from(self.policy.floor_sixteenths) * b);
        let stable = !self.policy.preserve_center || (1..8).all(|j| j == 4 || w[4] > w[0] + w[j]);
        Ok(supported && stable)
    }
    fn replace(&self, a: &[u8], b: &[u8], shadow: &mut [u8], budget: usize) -> Status<()> {
        check(
            (a == self.base && b == self.proposal) || (a == self.proposal && b == self.base),
            "unbound proposal",
        )?;
        replace_exact(a, b, shadow, budget.min(self.policy.writes))?;
        #[cfg(test)]
        if b == self.base {
            self.reversals.set(self.reversals.get() + 1);
        }
        Ok(())
    }
    fn measured(&self, bytes: &[u8], data: Id) -> Status<Review> {
        let tape = if data == self.development.id {
            &self.development
        } else if data == self.holdout.id {
            &self.holdout
        } else {
            return Err("unknown data");
        };
        check(
            bytes == self.base || bytes == self.proposal,
            "unknown payload",
        )?;
        if bytes == self.proposal {
            #[cfg(test)]
            match self.fault {
                1 => return Err("measurement failure"),
                2 => panic!("test measurement failure"),
                _ => {}
            }
        }
        let w = decode(bytes)?;
        let base = decode(&self.base)?;
        let old = simulate(tape, base)?;
        let new = if w == base {
            old.clone()
        } else {
            simulate(tape, w)?
        };
        summarize(tape, &old, &new, self.retention(w)?)
    }
    fn checked_measure(&self, bytes: &[u8], data: Id) -> Status<Review> {
        catch_unwind(AssertUnwindSafe(|| self.measured(bytes, data)))
            .map_err(|_| "measurement panic")?
    }
    fn trial(&self, data: Id) -> Status<Review> {
        let mut shadow = self.base;
        self.replace(&self.base, &self.proposal, &mut shadow, self.policy.writes)?;
        let result = self.checked_measure(&shadow, data);
        self.replace(&self.proposal, &self.base, &mut shadow, self.policy.writes)?;
        check(
            shadow == self.base && digest(&shadow) == self.policy.source,
            "rollback mismatch",
        )?;
        result
    }
    /// A rejected development preview cannot invoke holdout selection.
    pub fn preview(&self) -> Status<Receipt> {
        let development = self.trial(self.development.id)?;
        let holdout = if development.eligible {
            Some(self.trial(self.holdout.id)?)
        } else {
            None
        };
        let passes_offline = holdout.as_ref().is_some_and(|r| r.eligible);
        Ok(Receipt {
            original: self.policy.source,
            proposal: self.policy.candidate,
            restored: digest(&self.base),
            development,
            holdout,
            passes_offline,
        })
    }
}

#[derive(Clone)]
struct Run {
    reachable: i64,
    calls: i64,
    puts: i64,
    results: Vec<i64>,
}
fn step(payment: i64, next: i64) -> i64 {
    let v = 15 * next;
    let q = v.div_euclid(16);
    let r = v.rem_euclid(16);
    (payment + q + i64::from(r > 8 || (r == 8 && q % 2 != 0))).clamp(-4 * Q, 4 * Q)
}
fn simulate(t: &Frozen, w: [i64; 8]) -> Status<Run> {
    let m = t.indices.len();
    let mut inp = Vec::with_capacity(16 + 42 * m);
    inp.extend(w);
    inp.extend(w);
    inp.extend_from_slice(&t.features);
    let mut bands = vec![0; 18 * m];
    invoke(cuts, &inp, &mut bands)?;
    let mut tape = vec![0; 8 + 32 * t.n];
    tape[..8].copy_from_slice(&w.map(|v| L * v));
    let mut reachable = 0;
    for (i, (f, b)) in t
        .features
        .chunks_exact(21)
        .zip(bands.chunks_exact(9))
        .enumerate()
    {
        let slot = t.indices[i / 2];
        let k = 8 + 32 * slot + 16 * (i % 2);
        for side in 0..2 {
            let p = k + 8 * side;
            tape[p] = b[side];
            tape[p + 1..p + 8].copy_from_slice(&f[7 * side..7 * side + 7]);
        }
        if b[5] < 0 && b[6] > 0 && b[7] < 0 && b[8] < 0 {
            reachable += 1;
        }
    }
    let mut actions = vec![0; 2 * t.n];
    invoke(action, &tape, &mut actions)?;
    let mut calls = 0;
    let mut puts = 0;
    let mut rights = 2;
    for i in 0..t.n {
        if i % 4 == 0 {
            rights = 2;
        }
        let a = actions[2 * i];
        check(
            actions[2 * i + 1] == rights && (-1..=1).contains(&a) && a.abs() <= rights,
            "rights mismatch",
        )?;
        rights -= a.abs();
        calls += i64::from(a == 1);
        puts += i64::from(a == -1);
    }
    let mut triples = vec![0; 3 * t.n];
    let mut results = vec![0; 12 * t.n];
    for s in 0..12 {
        for i in 0..t.n {
            let j = 2 * (s * t.n + i);
            triples[3 * i..3 * i + 3].copy_from_slice(&[actions[2 * i], t.pay[j], t.pay[j + 1]]);
        }
        let out = &mut results[s * t.n..(s + 1) * t.n];
        invoke(settle, &triples, out)?;
        for (episode, v) in triples.chunks_exact(12).zip(out.chunks_exact(4)) {
            let mut totals = [0i64; 4];
            let mut rewards = [Some(0); 4];
            for j in (0..4).rev() {
                let r = match episode[3 * j] {
                    0 => 0,
                    1 => episode[3 * j + 1],
                    _ => episode[3 * j + 2],
                };
                if r == MISS {
                    totals[1] += 1;
                    totals[2] = -4 * Q;
                    totals[3] = 4 * Q;
                    rewards[j] = None;
                } else {
                    totals[0] += r;
                    totals[2] = step(r, totals[2]);
                    totals[3] = step(r, totals[3]);
                    rewards[j] = Some(r);
                }
            }
            check(totals == v, "independent NDU mismatch")?;
            #[cfg(runtime_host)]
            check(
                wp::episode(rewards).map_err(|_| "runtime NDU")? == v[2..],
                "runtime NDU mismatch",
            )?;
            #[cfg(not(runtime_host))]
            let _ = rewards;
        }
    }
    Ok(Run {
        reachable,
        calls,
        puts,
        results,
    })
}

fn summarize(t: &Frozen, base: &Run, new: &Run, retention: bool) -> Status<Review> {
    let ne = t.days.len();
    let mut order: Vec<_> = (0..ne).collect();
    order.sort_by_key(|i| t.days[*i]);
    let mut missing = [0; 12];
    let mut reference_missing = 0;
    let mut lower = [0; 12];
    let mut input = Vec::with_capacity(72 * ne);
    let mut independent = Vec::new();
    for s in 0..12 {
        for j in 0..3 {
            let mut by_day = std::collections::BTreeMap::<i64, i64>::new();
            for &i in &order {
                let k = 4 * (s * ne + i);
                let d = t.days[i];
                let x = match j {
                    0 => {
                        missing[s] += new.results[k + 1];
                        reference_missing += base.results[k + 1];
                        new.results[k]
                    }
                    1 => new.results[k + 2],
                    _ => new.results[k + 2] - base.results[k + 3],
                };
                input.extend([d, x]);
                *by_day.entry(d).or_default() += x;
            }
            let mut parts: Vec<_> = by_day.into_values().collect();
            parts.sort_unstable();
            let total = parts.iter().sum::<i64>();
            let worst = total - parts.iter().rev().take(2).map(|v| (*v).max(0)).sum::<i64>();
            independent.extend([total, worst, parts.len() as i64]);
        }
    }
    let mut out = [0; 108];
    invoke(risk, &input, &mut out)?;
    check(out.as_slice() == independent, "date deletion mismatch")?;
    for s in 0..12 {
        lower[s] = out[9 * s + 3].div_euclid(ne as i64);
    }
    let worst =
        |metric: usize| -> i64 { (0..12).map(|s| out[9 * s + 3 * metric + 1]).min().unwrap() };
    let mut pick = [0; 4];
    let summary = [
        ne as i64,
        new.reachable,
        2 * t.indices.len() as i64,
        new.calls,
        new.puts,
        missing.iter().sum(),
        worst(0),
        worst(1),
        worst(2),
    ];
    invoke(choose16, &summary, &mut pick)?;
    // The original Runtime planner additionally requires complete BASE quotes.
    let eligible = retention && reference_missing == 0 && pick[0] == 0;
    Ok(Review {
        episodes: ne,
        branches: 2 * t.indices.len(),
        reachable: new.reachable,
        calls: new.calls,
        puts: new.puts,
        missing,
        lower,
        worst_cash: worst(0),
        worst_lower: worst(1),
        worst_gain: worst(2),
        retention,
        eligible,
    })
}

#[cfg(runtime_host)]
impl wp::Backend for Offline {
    fn replace(
        &self,
        old: &[u8],
        new: &[u8],
        shadow: &mut [u8],
        budget: usize,
    ) -> anyhow::Result<()> {
        Offline::replace(self, old, new, shadow, budget).map_err(anyhow::Error::msg)
    }
    fn measure(&self, bytes: &[u8], data: Id) -> anyhow::Result<wp::Panel> {
        let r = self
            .checked_measure(bytes, data)
            .map_err(anyhow::Error::msg)?;
        Ok(std::array::from_fn(|i| wp::Scenario {
            lower: r.lower[i],
            unknown: r.missing[i] as u32,
            retention_ok: r.eligible,
        }))
    }
}

#[cfg(runtime_host)]
impl Offline {
    /// Use Runtime's immutable-source transaction and holdout routing, with one bound proposal.
    pub fn runtime_preview(&self) -> anyhow::Result<Option<wp::Preview>> {
        let p = &self.policy;
        let policy = wp::Policy {
            source: p.source,
            development: p.development,
            holdout: p.holdout,
            development_end_ms: self.development.last,
            holdout_start_ms: self.holdout.first,
            max_writes: p.writes,
            max_l2: p.max_l2,
            protected: Vec::new(),
        };
        wp::preview(self, &policy, &self.base, &[&self.proposal])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const H: i64 = 1 << 24;
    const P: i64 = 1 << 26;
    fn tape(first_day: i64, mode: u8) -> Vec<u8> {
        let n = 24;
        let mut x = vec![TAG, n, n];
        x.extend((0..n).map(|i| (first_day + i / 4) * 86_400_000 + i % 4));
        x.extend(0..n);
        for i in 0..n {
            for _ in 0..2 {
                let h = [-4 * H, -3 * H, -H, -H / 4, H / 2, 2 * H, 3 * H];
                x.extend(h);
                x.extend(h.into_iter().rev());
                let mut p = [0; 7];
                p[if i % 2 == 0 { 6 } else { 0 }] = P;
                x.extend(p);
            }
        }
        for s in 0..12 {
            for i in 0..n {
                let r = 2 * Q - (s % 4) * Q / 8;
                let pair = if mode == 1 || mode == 3 && s == 11 {
                    [-r, -r]
                } else if mode == 2 && s == 2 && i == 1 {
                    [MISS, MISS]
                } else if i % 2 == 0 {
                    [r, -r]
                } else {
                    [-r, r]
                };
                x.extend(pair);
            }
        }
        x.into_iter().flat_map(i64::to_le_bytes).collect()
    }
    fn frozen(day: i64, mode: u8) -> Frozen {
        let b = tape(day, mode);
        Frozen::parse(&b, digest(&b)).unwrap()
    }
    fn fixture(a: u8, b: u8) -> Offline {
        let base = payload([C / 32, 0, 0, 0, 31 * C / 32, 0, 0, 0]).unwrap();
        let proposal = payload([3 * C / 16, 0, 0, 0, 13 * C / 16, 0, 0, 0]).unwrap();
        let dev = frozen(101, a);
        let held = frozen(108, b);
        let p = Contract {
            source: digest(&base),
            candidate: digest(&proposal),
            development: dev.id(),
            holdout: held.id(),
            writes: 2,
            max_l2: 0.25,
            floor_sixteenths: 13,
            preserve_center: true,
        };
        Offline::bind(p, base, proposal, dev, held).unwrap()
    }

    #[test]
    fn verify_native_dual_certificate() {
        let a = (true, 30, [H; 8]);
        assert_eq!(
            verify_impossibility(&[a, (false, 30, [-H; 8])]).unwrap(),
            [0; 8]
        );
        assert!(verify_impossibility(&[a, (false, 29, [-H; 8])]).is_err());
        assert!(verify_impossibility(&[(false, 30, [-H; 8])]).is_err());
        assert!(verify_impossibility(&[(true, 1 << 31, [-H; 8])]).is_err());
    }
    #[test]
    fn success_two_panels_and_reverse() {
        let host = fixture(0, 0);
        let r = host.preview().unwrap();
        assert!(r.passes_offline && r.development.retention);
        assert_eq!(r.development.reachable, 48);
        assert_eq!((r.development.calls, r.development.puts), (6, 6));
        assert!(r.development.worst_gain > 0);
        assert_eq!(r.original, r.restored);
        assert_eq!(host.reversals.get(), 2);
    }
    #[test]
    fn no_runner_up_on_last_scenario_loss() {
        let host = fixture(0, 3);
        let r = host.preview().unwrap();
        assert!(r.development.eligible && !r.passes_offline);
        assert!(r.holdout.unwrap().worst_cash < 0);
        assert_eq!(r.original, r.restored);
        assert_eq!(host.reversals.get(), 2);
    }
    #[test]
    fn development_hole_and_negative_skip_holdout() {
        for mode in [1, 2, 3] {
            let host = fixture(mode, 0);
            let r = host.preview().unwrap();
            assert!(r.holdout.is_none() && !r.passes_offline);
            if mode == 2 {
                assert_eq!(r.development.missing[2], 1);
            }
            assert_eq!(r.original, r.restored);
            assert_eq!(host.reversals.get(), 1);
        }
    }
    #[test]
    fn stronger_retention_rejects_profitable_trial() {
        let mut host = fixture(0, 0);
        host.policy.floor_sixteenths = 14;
        let r = host.preview().unwrap();
        assert!(r.development.worst_gain > 0 && !r.development.retention && r.holdout.is_none());
        assert_eq!(host.reversals.get(), 1);
    }
    #[test]
    fn callback_error_and_unwind_both_reverse() {
        for reason in [1, 2] {
            let mut host = fixture(0, 0);
            host.fault = reason;
            let original = host.base;
            let err = host.preview().unwrap_err();
            assert_eq!(
                err,
                if reason == 1 {
                    "measurement failure"
                } else {
                    "measurement panic"
                }
            );
            assert_eq!(host.base, original);
            assert_eq!(host.reversals.get(), 1);
        }
    }
    #[test]
    fn stale_budget_noncanonical_and_unbound() {
        let host = fixture(0, 0);
        for (offset, budget) in [(31, 2), (0, 1)] {
            let mut shadow = host.base;
            if offset > 0 {
                shadow[offset] ^= 1;
            }
            let old = shadow;
            assert!(
                host.replace(&host.base, &host.proposal, &mut shadow, budget)
                    .is_err()
            );
            assert_eq!(shadow, old);
        }
        for f in [f32::NAN, -0.0, 0.12500001, f32::INFINITY] {
            let mut bad = host.base;
            bad[4..8].copy_from_slice(&f.to_le_bytes());
            assert!(decode(&bad).is_err());
        }
        assert!(host.checked_measure(&host.base, [9; 32]).is_err());
        let mut shadow = host.base;
        assert!(host.replace(&host.base, &[0; 32], &mut shadow, 8).is_err());
        assert_eq!(shadow, host.base);
    }
    #[test]
    fn corrupted_evidence_and_policy() {
        let mut wire = tape(4, 0);
        let h = digest(&wire);
        *wire.last_mut().unwrap() ^= 1;
        assert!(Frozen::parse(&wire, h).is_err());
        for i in 0..6 {
            let mut host = fixture(0, 0);
            match i {
                0 => host.policy.candidate[0] ^= 1,
                1 => host.policy.source[0] ^= 1,
                2 => host.policy.development[0] ^= 1,
                3 => host.policy.max_l2 = 0.01,
                4 => host.policy.writes = 1,
                _ => {
                    host.holdout = frozen(103, 0);
                    host.policy.holdout = host.holdout.id();
                }
            }
            assert!(
                Offline::bind(
                    host.policy,
                    host.base,
                    host.proposal,
                    host.development,
                    host.holdout
                )
                .is_err()
            );
        }
    }
    #[test]
    fn malformed_measurement_triggers_reverse() {
        let mut host = fixture(0, 0);
        let mut data = tape(101, 0);
        let n = data.len();
        data[n - 8..].copy_from_slice(&MISS.to_le_bytes());
        host.development = Frozen::parse(&data, digest(&data)).unwrap();
        host.policy.development = host.development.id();
        assert_eq!(host.preview().unwrap_err(), "native rejection");
        assert_eq!(host.reversals.get(), 1);
    }

    #[cfg(runtime_host)]
    #[test]
    fn actual_weight_program_routes_and_reverses() {
        for (a, b, expected, count) in [
            (0, 0, Some(true), 2),
            (0, 3, Some(false), 2),
            (2, 0, None, 1),
        ] {
            let host = fixture(a, b);
            let r = host.runtime_preview().unwrap();
            assert_eq!(r.as_ref().map(|p| p.passes_offline), expected);
            if let Some(p) = r {
                assert_eq!(p.restored, host.policy.source);
                assert_eq!(p.writes, 2);
            }
            assert_eq!(host.reversals.get(), count);
        }
        for reason in [1, 2] {
            let mut host = fixture(0, 0);
            host.fault = reason;
            assert!(host.runtime_preview().is_err());
            assert_eq!(host.reversals.get(), 1);
            assert_eq!(digest(&host.base), host.policy.source);
        }
    }

    #[test]
    #[ignore = "requires the private T and N replay archive"]
    fn private_preserved_endpoint() {
        let root = std::path::PathBuf::from(std::env::var_os("WSP16_FIXTURE").unwrap());
        let load = |name: &str, expected: &str| {
            let b = std::fs::read(root.join(name)).unwrap();
            let h = digest(&b);
            assert_eq!(
                h.iter().map(|x| format!("{x:02x}")).collect::<String>(),
                expected
            );
            (b, h)
        };
        let (a, source) = load(
            "base.f32",
            "30456a0cdfc5d7b52836d7564eac3e0acf605e06e7d2abf6ab1220edba0e0f85",
        );
        let (b, candidate) = load(
            "proposal.f32",
            "7fd4cd0c6728a213573724cfb38a66e929f94a13d5f4b66c88eee09003aae7e8",
        );
        let (x, development) = load(
            "T.i64",
            "505cca505f2af60351716a6e7387eb01bd12d4d60ec09ff30c483414b91e910d",
        );
        let (y, holdout) = load(
            "N.i64",
            "81be41a9ea5a2d872fcffc5c04bccbf985dd305f98b28b8c49c0443c87b2b210",
        );
        let p = Contract {
            source,
            candidate,
            development,
            holdout,
            writes: 8,
            max_l2: 0.1,
            floor_sixteenths: 13,
            preserve_center: true,
        };
        let host = Offline::bind(
            p,
            a.try_into().unwrap(),
            b.try_into().unwrap(),
            Frozen::parse(&x, development).unwrap(),
            Frozen::parse(&y, holdout).unwrap(),
        )
        .unwrap();
        let r = host.preview().unwrap();
        let d = r.development;
        assert_eq!(
            (d.episodes, d.branches, d.reachable, d.calls, d.puts),
            (200, 1018, 1000, 1, 4)
        );
        assert_eq!(d.missing, [0; 12]);
        assert_eq!(
            (d.worst_cash, d.worst_lower, d.worst_gain),
            (681360483, 383360275, -182774181441)
        );
        assert!(d.retention && !d.eligible && r.holdout.is_none() && !r.passes_offline);
        assert_eq!(r.original, r.restored);
        assert_eq!(host.reversals.get(), 1);
        #[cfg(runtime_host)]
        {
            assert!(host.runtime_preview().unwrap().is_none());
            assert_eq!(host.reversals.get(), 2);
        }
    }
}
