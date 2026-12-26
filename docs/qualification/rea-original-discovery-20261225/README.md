# New original discovery input for the existing REA mapping gate

This snapshot contains a new execution of the unchanged dependency probe at
Runtime commit `b3803bdc092258d40752a53c3edcd9d8bc028fe4`. Its stdout is retained byte for
byte. The capture was made in a generic task executor with `/home/agent`; no
personal path, directory candidate name, device identifier, or hostname was
emitted. No post-capture redaction or historical stdout rehashing was performed.

## Scope

This is one current isolated Linux executor observation. It does not refresh or
qualify the seven historical configured aliases. Component availability is
derived only from the commands actually observed in this capture. Unprobed
providers and platforms remain unprobed, and every component's qualification is
`NOT_ESTABLISHED`. The old ENVIRONMENT and LEDGER files remain unchanged.

The generated ledger preserves the authenticated catalog snapshot and all
operation implementation, scope, required-gate and qualification fields:
**229 published tools, 18 families, 37 native interfaces, 229 OPEN, 0 qualified**.
All original mapped source bytes are recorded in SOURCE_MANIFEST.json. Source
and historical publication hashes are reprojected as inventory only; no old
execution receipt is promoted to a current qualification.

## Original capture

- Probe: `scripts/rea_dependency_probe.py`
- Probe SHA-256: `14fc3a083965574393a9808c83a8533c88609e76973ce3a29a819795e604c5a9`
- Original stdout SHA-256: `7c3119693075a1e60f1a21522345d73a7cdc2262827979726c5466733e418b8e`
- Exact argv, UTC timing, exit status and raw output digests:
  `original-probe.process.json`
- Original stdout/stderr: `original-probe.stdout`, `original-probe.stderr`
- Publication preconditions, checked without changing stdout:
  `PUBLICATION_CHECK.json`

The capture helper executes the probe with `subprocess.run`, waits for exit,
retains stdout and stderr, flushes and fsyncs both files, and checks that the
inline observation reproduces the original sorted JSON stdout exactly.
It never starts an ADB server or queries a device. The producer and resulting
files provide reviewable execution evidence, not a proof against a malicious
operator able to rewrite the repository.

## Unchanged validator and actual results

The workflow first checks the original raw stdout/stderr hashes, process output
binding, exact full inline observation value, frozen probe bytes and single
executor scope using `check_capture.py`. Its nine positive/tamper controls run
from `check_capture_tests.py`. These are read-only checks and never generate or
update a ledger. The workflow then selects the saved new input paths explicitly
and runs the same existing mapping checker:

```sh
python3 -B scripts/rea_compatibility_ledger.py check-mapping \
  --environment docs/qualification/rea-original-discovery-20261225/ENVIRONMENT.json \
  --ledger docs/qualification/rea-original-discovery-20261225/LEDGER.json
```

Observed result: exit **0**, `mapping_check: PASS`,
`raw_reference_authenticity: NOT_REVERIFIED`, `parity_gate: OPEN`.
Adding `--require-parity` returns **3**. All **29 original ledger integrity and
refusal tests** passed. Original command lines, stdout/stderr and process
receipts are retained alongside CAPTURE_VALIDATION.json.

The checker implementation, default historical input paths, npm/Git raw pins,
required parity gates and legacy evidence remain unchanged. Calling the checker
without the new input arguments still selects the unavailable original
historical stdout and refuses it. The separate public-documentary check from
PR #730 continues to classify those files as derivatives.

## What this selection restores

This selection addresses the frozen mapping step in Runtime CI's exact-head and
prospective-merge jobs and in Repository hygiene. It does not establish that
the remaining Rust, Python, integration or release steps passed. Those jobs
must execute against the final published head and prospective merge.

Full `generate --cache` / `check --cache` authentication retains its original
requirements: exact reference files and pinned upstream Git bytes. The original
Actions artifact 13194916757 from run 41555825978 is no longer listed by the API
when this follow-up was prepared. Recover the verified byte-identical cache,
or run a fresh pinned npm/Git oracle with separately reviewed new provenance and
raw pins. This mapping snapshot neither supplies that cache nor changes those
requirements. Complete operation parity remains OPEN.

## Reproduce the capture

Use a clean checkout at the fixed source commit and a new output directory:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 capture_and_check.py \
  --repo /path/to/clean-b3803bdc-checkout \
  --output /path/to/new-capture-directory
```

The helper pins its read set to that Git commit and checks the generic executor
publication preconditions. On another host it may refuse publication rather
than alter stdout. A new successful run has its own timestamp, stdout digest
and evidence; it does not reproduce the historical bytes in this directory.
