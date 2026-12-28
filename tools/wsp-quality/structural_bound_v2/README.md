# Division-free exact structural-bound kernel, version 2

This separate 54-operation HIA Core preserves version 1's ABI and exact Q48
specification. The function remains
`wsp_structural_calls_lower_q48(k: u64, j: u64) -> u64`, with k first.
It contains no division opcode and stays within the installed profile's
64-operation budget. Invalid inputs are sanitized before the arithmetic,
and the final output is zero.

## Exact transformation

For valid inputs, N=j+9 lies in [9,29]. The algorithm tests the five quotient
bits 16,8,4,2,1 by comparison and conditional subtraction of k times each bit.
It computes floor(N/k)+1=ceil((j+10)/k) exactly.

Let C=733007751850, so 2^41=3*C+2. For 0<=k<=512:

```text
floor(k*2^41/3) = k*C + floor(2*k/3)
floor(2*k/3)    = floor(1366*k/2048).
```

The second identity follows because 1366/2048=2/3+1/3072.
The added fraction k/3072 is at most 1/6; even the largest residue 2/3
stays below the next integer. The expression therefore computes:

```text
q = (k*C + ((1366*k) >> 11)) >> (j+m)
  = floor((k * 2^50)/(1536 * 2^(j+m))).
```

Flooring the division by 3 before the final power-of-two division preserves
the integer quotient. Both shifts are valid: 11 is fixed and 1<=j+m<=50.
All selected intermediate values fit u64. The conditional subtraction uses
defined wrapping subtraction on both branches, selecting the original
remainder when the threshold is too large. No fractional approximation or
weaker numerical specification was introduced.

## Actual results

The independently emitted ELF contains 1824 bytes of machine text and a
528-byte function frame. It used hia-direct plus GNU ld, with no LLVM/C/Rust
code generation or external assembler.

All 10,773 domain combinations and 149 invalid boundaries were executed on
this actual ELF. All 10,922 calls matched the independent Fraction oracle
and the corresponding saved version-1 native observations. The old ELF was
not executed again for that comparison. Twelve invalid host-value cases were
refused before FFI. The qualification took 0.209144 wall seconds and 0.203103
host CPU seconds. QUALIFICATION.json pins both the current ELF and the
previous observation file.

## Precise independent-proof gap

The service's native encoding check passed. Its independent lowering check
returned **unsupported**, with this first rejection:

```text
E_HIA_SAFE_CORE: operation lies outside Safe Core: int.mul.wrap
```

The installed checker source is SHA256
e5b5bc6d495a42b9373270c28b6969e0223c622091220780aa14a2fa5a0e6ba5,
identical to hepta/hia_safe_core.py fetched at Hepta commit prefix 321daf28.
Its closed Core inventory excludes multiplication, division and both shifts.
This is a source-profile rejection before solver obligations; it is neither
a numerical counterexample nor a machine proof.

A separately inspected newer upstream revision,
e8e4620c38ddad64a57a8fc54aed027fb85b82b7, includes int.mul.wrap in Safe Core
but still excludes int.shl.checked and int.shr.checked. Its x86 decoder
includes C1 immediate shifts, while the inspected closed dispatch does not
include D3 register-count shifts. That newer source was not installed or
substituted for the service. The service's original proof result remains
unchanged.

The capability_gap_v1 directory contains four two-operation minimal Core
fixtures and an exact-source precheck reproducer. It verifies the pinned
source hash, executes only its original _profile admission definitions, and
observes the four expected unsupported-operation rejections. This isolated
source precheck does not run the full Core verifier, ELF decoder or solver,
and is not represented as full checker or native-machine validation. Its
result is PROFILE_GAP.json. The full 54-operation candidate additionally has
the actual service native-verification receipt pinned in NATIVE_MANIFEST.json.

Closing the independent-proof gap requires explicit source semantics and
machine-decoder coverage for the needed operations under a separately
identified validator; merely changing an allowlist would not establish the
missing semantics. No validator, profile limit, service registration or
production installation was changed here.

## Reproduce the numerical qualification

Retain the version-2 ELF and version-1 full observation file from the private
bundle, then use a new output directory:

```bash
python qualify_structural.py \
  --native /absolute/path/STRUCTURAL_BOUND.so \
  --sha256 423758e64c3ec215ce0bc9006381ca92a8785f0f3bbeb1dea95b0859683371d3 \
  --previous-observations /absolute/path/v1/OBSERVATIONS.private.json \
  --previous-sha256 9ac4dd2c0cf053ac0ebfa906b283c92ef3f92120e52cb1fad684f1429269e71d \
  --output-dir /absolute/path/new-qualification
```

For the minimal capability precheck, supply the exact pinned checker source:

```bash
python capability_gap_v1/reproduce_profile_gap.py \
  --pinned-safe-core-source /absolute/path/hia_safe_core.py \
  --output /absolute/path/new-gap-directory/PROFILE_GAP.json
```

The output directory for that precheck must already exist. It writes the four
minimal fixtures alongside its result.

## Scope

The same numerical-only boundary as version 1 applies. The kernel does not
establish sample provenance, IID assumptions, model-law FOSD, population
coverage, deployment eligibility or total compute savings. It does not
change the original 42 rejected quality gates. The fixed source, native
artifacts, full observations, unsupported proof result and profile precheck
are retained separately from version 1.
