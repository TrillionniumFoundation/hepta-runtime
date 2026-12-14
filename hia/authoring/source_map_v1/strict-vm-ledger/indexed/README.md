# Indexed source-map official VM revalidation

All 398 retained indexed native comparisons now also complete under the unchanged official VM at 10,000,000 steps and 128 MiB, including the original _Machine.report ledger. Input, output and workspace bytes, including unused suffixes, match the original native observations. There are no budget stops. This supplement executes zero native calls and zero Rust calls.

The original 60,000,000-step / 160 MiB comparisons, which did not call _Machine.report, remain historical evidence. No original source, image, observation or test was changed. This new audit is separately attributable to evidence/JOB.json.

The original indexed source is b3b077e8553ef07ce51e9a130e146120a25d6eff3d66dc7ebc6883df8e6862ee. The original 39-file indexed publication manifest is 6644 bytes, SHA-256 194211b6ad9fe6d2d813f8415bfbdcc959bb413e33313dd335dbe0bfd469caf6. HEPTA_LEDGER_INPUTS.json pins 57 official files at Hepta 09b54a915d22d268cb8912600b91783923da9c87. No guard or budget is changed.

## Reproduce

Supply the original indexed package and a matching official checkout or overlay. Select a fresh external output directory.

~~~sh
python3 -I -B qualify_indexed_official_vm_v1.py \
  --indexed-package "$INDEXED_PACKAGE" \
  --hepta "$HEPTA09" \
  --official-inputs HEPTA_LEDGER_INPUTS.json \
  --output "$FRESH_OUTPUT"
~~~

The recipe verifies all original package files, scans all 2760 regular archive members (1,576,356,417 expanded bytes) with path/type/size bounds, and reads the 1592 selected buffers/receipts directly from the fixed archive. It executes exactly the original selected 398 cases, compares whole buffers, calls the original ledger validator, and rechecks retained inputs. A semantic or byte mismatch fails. An actual future budget stop is recorded as incomplete with its partial buffers and ledger, never as a completed match.

RESULT.json is the unmodified actual result. The archive contains the exact 398 ledger files and streaming log. No native loader is invoked. Public routing, production activation, whole-runtime replacement and legacy retirement remain unqualified.
