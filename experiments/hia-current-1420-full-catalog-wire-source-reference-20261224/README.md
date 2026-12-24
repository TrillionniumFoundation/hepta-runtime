# Current full catalog source projection: qualification scope boundary

Exact Runtime `4544be62643af7116c2a59a588f685dd0dfafa7e`, Core `9a82b6d732ea3458b25f44ca1c5e7a611d092e07`, immutable current 679909-byte catalog and exact reauthored catalog wire source `ac37402323cc1ff67db14db206eadf9109adec3f1a60e479f78b124479d12709`. The historical compact default, native Direct runner, source program and all ordinary/public limits are unchanged.

* The original stock full-catalog test fixture selects 1MiB output and 1MiB workspace, and the original native child caps each at 1MiB. The actual corresponding private source observation refuses with 4294967293 in 809 steps before projection; the original preflight key-slot storage alone requires 4194304 bytes for the exact full current catalog. No fixed native bound is raised here.
* The original source reference helper uses a private invocation budget of 50000000 steps. With the **original service** output 8389120 and workspace 33554432, the initial actual private source observation still ends at 50000001 steps in the finite step refusal with no projection. This is preserved separately; no claim of stock test pass.
* A distinct explicit **private source diagnostic** (250000000 step limit, same original service buffers; not formal evaluator or native qualification) returns in 188522982 steps, output 205603 bytes, all twelve complete typed catalog rows. Actual returned bytes match the independent original lexical-row oracle exactly, including source JSON escapes, field values and schema text, SHA256 `ad369ed521f58e010736dae5aa4dc3ca63c11d2efe16faf89f5f3bee7396f497`. The exact returned projected wire is preserved, not a reconstructed response. The formal receipt validator actually rejects this over-budget private source observation because the original public maximum is 10000000; no formal evaluation receipt is claimed, generated, or substituted.

Actual inclusive source diagnostics: 150927789 steps in JSON decode (preflight 75242977 nested), 37489744 across 24 `compact` calls, 83343 in 12 `entry_valid` calls. The twice-per-row count/emission passes scan 1356566 original row bytes. The full private source runtime was about 400 seconds; this is an instrumented reference model, not native timing. The bulk cost is JSON decode and preflight, not just catalog projection. A conservative source-only roomy-output optimization could skip the no-write counting scan only if every original row is valid and the raw span, output remaining bound and arithmetic are independently proven; the exact original tight/uncertain path must remain intact. It would not resolve the existing 1MiB/50M/10M boundaries.

Reproduce only on clean exact source references, no owner/native selection:

```sh
python3 -I -B qualify_full_catalog_projection.py --runtime /path/to/runtime --hepta /path/to/core --profile stock-1m --output /tmp/stock1m.json
python3 -I -B qualify_full_catalog_projection.py --runtime /path/to/runtime --hepta /path/to/core --profile stock-50m-service-buffers --output /tmp/stock50m.json
python3 -I -B qualify_full_catalog_projection.py --runtime /path/to/runtime --hepta /path/to/core --profile explicit-full-source --output /tmp/explicit.json
python3 -I -B compare_exact_catalog_wire.py --catalog /path/to/core/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json --actual-wire /tmp/explicit.wire.json --output /tmp/lexical.json
```

The larger private reference budget does not modify the original formal evaluator, native runner, current service, compact validator, registry or deployment. No native compiler, target, physical service, installed owner or business route was activated. The physical current full-catalog native qualification remains open.
