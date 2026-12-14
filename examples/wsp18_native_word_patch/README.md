# Native HIA exact parameter-word patch

This small primitive performs the actual parameter-buffer edit in HIA. It
validates every patch record before writing any output, requires exact old
word matches, copies the base buffer, and replaces the permitted words. The
same compiled primitive applies an inverse patch to restore the original
word bytes. It is separate from the numerical solver in
[`../wsp18_native_ldlt`](../wsp18_native_ldlt/README.md).

The compiled image contains the generated validator and writer plus the
source-pinned HIA byte-load, byte-store and finite-binary64 predicates. It
uses integer operations to inspect IEEE-754 word bits. There is no Python or
Rust numeric callback in the patch path. The existing Python compiler emits
the native x86-64 image directly; compilation is not self-hosted. All symbols
have the independent `wsp18_patch_` prefix.

## Contract

The entry point takes three borrowed byte buffers: read-only base words,
read-only patch records, and mutable output. The caller must provide valid,
disjoint buffers that remain stable throughout one synchronous call. The
output must have exactly the same byte length as the base.

Each base word is eight little-endian bytes. Each patch record is 24 bytes:

| Field | Encoding | Meaning |
| --- | --- | --- |
| Word index | Little-endian `u64` | Zero-based word index in the base buffer |
| Expected old word | Little-endian `u64` | Exact original binary64 bits |
| Replacement word | Little-endian `u64` | Exact replacement binary64 bits |

The base is bounded at 65,536 bytes, or 8,192 words. Patch records are bounded
at 196,608 bytes, enough to edit every word at that bound. Buffer lengths
must be exact multiples of their respective record sizes. Index bounds are
checked before computing byte offsets. Indices must be strictly increasing,
so descending records and every duplicate are refused.

Both targeted old words and replacement words must be finite binary64
values. Requiring the targeted old word to be finite is deliberate: every
accepted patch can then pass the same finite-value gate when reversed.
Positive and negative zero, subnormals, and finite extreme values are
accepted with their exact bits preserved. Expected `+0` does not match an
actual `-0`. Untargeted words are copied as opaque bytes, including any NaN
or infinity; whole-model finite-value policy belongs to the host.

The primitive first validates **all** records. Only after that pass succeeds
does it copy the base and apply the replacements. On a validation refusal,
every output byte remains at its incoming value. Both input buffers remain
unchanged on every return. An empty patch copies the base exactly; three
empty buffers form a successful empty identity operation.

| Return value | Meaning |
| --- | --- |
| Base byte length, from 0 to 65,536 | Complete success |
| `0xffffffff` | Invalid length, record extent or declared size bound |
| `0xfffffffe` | Non-increasing or duplicate word index |
| `0xfffffffd` | Word index outside the base buffer |
| `0xfffffffc` | Expected old word does not match exact base bits |
| `0xfffffffb` | Targeted old or replacement word is nonfinite |

The existing borrowed-buffer ABI may additionally reject an invalid foreign
call using higher status bits. Hosts must reject the complete status unless
it equals the expected base byte length.

## Why the inverse restores bytes

For each accepted record `(index, old, new)`, use the inverse record
`(index, new, old)` in the same index order. The forward output contains
exactly `new` at every targeted index, so every inverse expected-word check
passes. Both values passed the finite gate, so the inverse replacements
also pass. Strict index ordering is preserved, and every untargeted word is
copied. The result therefore equals the original base word buffer bit for
bit, under the stated stable-buffer call contract.

This is an in-memory validation and editing property. It does not make a
file-system transaction crash-atomic or durable. The host still supplies
model schema, tensor layout, full-artifact identity, permitted support,
numeric and task-quality budgets, candidate selection, persistence and
adoption authority. Exact old words alone do not authenticate an entire
checkpoint or prove that a weight change improves the model. This example
does not change any deployed pointer or call the Runtime adoption APIs.

## Executed qualification

`evidence/qualification.json` binds the source files and actual compiled
image to the following executed checks:

- Six successful native contract calls cover signed zeros, subnormals,
  finite extremes, untouched nonfinite words, empty patches, an empty base,
  the maximum admitted packet size, and exact native inverse recovery.
- Thirty-one synthetic refusal cases cover length and output mismatches,
  partial records, explicit size limits, last/out-of-range and `u64::MAX`
  indices, duplicates, descending order, stale old words, signed-zero
  expected-word mismatches, and NaN/infinite old or new targeted values.
  Refusals after an earlier valid record also leave all output bytes intact.
- A real trained finite synthetic HCSN fit53 A head supplies 196 parameter
  words. The fixed candidate from the adjacent HIA-solver integration changes
  exactly 49 words in continuation output row zero. The native output equals
  the independently expected complete tensor packet. All other 147 words
  remain unchanged, and the inverse restores all 1,568 original head bytes.
- Reconstructing the model from that native output produces the **exact same
  JSON candidate bytes** already tested by the adjacent integration against
  NumPy on all 210 states of the first original TRAIN world. That earlier
  functional run had zero HIA-versus-NumPy action disagreements. There is no
  new efficacy or quality claim here.
- Four actual-packet refusals test a stale 49th word, a NaN in the 49th
  replacement, replaying a forward patch on its already edited candidate,
  and applying an inverse patch to the wrong parent. Every refusal preserves
  both input buffers and all output bytes. The original compressed model
  file remains unchanged.

In total, eight successful native calls and 35 refusals are checked. The
tests use real allocated buffers with declared extents. They do not probe
invalid memory addresses or claim whole-language memory-safety proof.

## Reproduce

Use the same clean, source-pinned Hepta compiler as the adjacent solver:

```sh
python3 -B build.py /absolute/Hepta-at-4eb5d124 --out target/run1
```

The build imports shared authoring and byte helpers from the adjacent
example, checks their existing source hashes, checks the compiler commit
and selected source tree, and proves both imported and namespaced ASTs
preserved by inverse renaming. The generated source is checked in; a
differing generated file or an existing compiler output path is refused.

The public, fixture-free contract checks can be run independently:

```sh
python3 -B - <<'PY'
from pathlib import Path
from qualify import NativePatch, acceptance, refusals
native = NativePatch(Path("target/run1"))
print(acceptance(native))
print({"refusal_cases": len(refusals(native))})
PY
```

For the full retained qualification, first reproduce the adjacent fixed
checkpoint integration with authorized access to its private fixtures:

```sh
python3 -B qualify.py \
  --target target/run1 \
  --audit-root /absolute/neuron_math_audit \
  --candidate-file /absolute/private-integration/candidate_hia.json \
  --private-out /absolute/outside-this-repository/fresh-native-patch-run
```

The actual candidate hash must match the adjacent functional report. The
new output directory must be outside this repository and must not exist.
Private base/patch/output packets and the candidate stay there; the public
report contains only identities and contract results. The retained build
and qualification are engineering evidence, not statistical preregistration,
live pocket4 model access, GPU execution, production rollback or a model
quality comparison against gradient training.
