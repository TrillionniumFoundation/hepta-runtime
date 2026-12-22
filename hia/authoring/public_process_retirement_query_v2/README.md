# Current retirement-query predicates in HIA

This additive component implements the current pure query predicates for
`process_retire_unobserved`. It accepts the exact current qualified-helper tuple
and the existing legacy-helper tuple, preserving their distinct closed key sets
and the original refusal precedence. It has no filesystem effects or public
route registration. The earlier v1 query component and its receipts remain unchanged.

## Exact source boundary

The reference is `src/mcp/runtime/launch_retirement.py` from Runtime commit
`74c7b6f9d1af56faa8927955117a05eb66647490`, Git blob
`cac6226d7b883c1092eea5f595e304f5880d03a5`: 19,711 bytes, SHA256
`4472fa235843d510d8f72070e293a973a35ba878d4de1ffd804bee646f93da86`.
That same blob was rechecked at public head
`577690346339a361ee24ed0f90ff6cb3a75ada1c`.

The comparison executes only the unchanged ASTs of `_retirement_fail`,
`_retirement_validate_query` and `_retirement_qualification`, with the exact
referenced constants. Qualification is called through the original query
validator with `retained=False`. No original filesystem function executes.

Observation mode retains the four binding checks and permits unrelated extra
fields. Management mode selects one of two exact scopes:

| Qualification | Required management scope |
| --- | --- |
| Legacy helper | The original eight keys, including `old_start_helper_sha256` |
| Current v2 profile | Eleven keys: four binding keys, host alias, launch-unknown state, literal boolean acknowledgement and four current qualification fields |

Matching the current profile requires its exact current helper, legacy helper
and closure tuple. The previous, retained and pre-diagnostic fence tuples are
refused for new management requests. Their use when reading existing immutable
fences is outside this query component.

The original order is preserved: reject a non-object, reject an invalid binding,
establish helper qualification, then check the closed scope and remaining
management fields. A malformed current tuple cannot fall back to a valid legacy
helper. A wrong profile with a valid legacy helper reaches legacy qualification
but still fails the closed key set if the extra profile remains.

## Private ABI

The request is `HRLTQ002`, followed by little-endian u64 values for version 2,
management mode 0 or 1, and the JSON byte length, then the exact UTF-8 JSON bytes.
Output and workspace are each exactly 131,072 bytes. The old `HRLTQ001` request
is refused by this successor.

| Returned u32 | Meaning |
| --- | --- |
| 0 | Query predicate accepted; no effect authority granted |
| 16 | `RETIREMENT_QUERY_NOT_OBJECT` |
| 17 | `RETIREMENT_ORIGINAL_BINDING_INVALID` |
| 18 | `RETIREMENT_EXPLICIT_SCOPE_REQUIRED` |
| 19 | `RETIREMENT_CURRENT_QUALIFICATION_REQUIRED` |
| 20 | `RETIREMENT_QUALIFIED_HELPER_REQUIRED` |
| `0xffffffe0`–`0xffffffe4` | Existing frame, capacity, JSON syntax, limit and duplicate-key refusals |

The output remains the existing decoded JSON arena. Callers must check the
returned status. Decoder scratch can remain after refusal and grants no admission.

The unchanged private JSON profile allows at most 65,536 JSON bytes and 512
nodes, with the retained depth setting of 64. It requires Unicode scalar values
and rejects duplicate decoded keys within each object. The exact retained
boundary behavior, including nested empty containers, remains covered.
The equivalence domain is ordinary Unicode-scalar JSON, not arbitrary Python
objects or an unbounded public-tool argument domain.

## Actual native observation

The generated HIA source is 172,763 bytes, SHA256
`6464cb7dfd1d21fe810b1822326387ea73bfed97969e1f750a5da01c54b1c8fa`.
It has 31 functions, 683 blocks and 2,789 operations, within the original
128-function, 1,536-block and 8,192-operation budgets.

The retained B2 compiler is 628,815 bytes, SHA256
`b2cbc184621285bcff401cbe89236a5c5148866bdc762d1f6f4f82615ccce619`.
Its B0/B1/B2 custody came from the already completed controller-tools
component report, SHA256
`cb20c12f2a679d879c0934d0ba6292b75726a0dbbf3c2613fcc7f794817502b0`.
Only this new query module was compiled. B0/B1/B2, R5 and complete controller
qualification were not rerun.

The actual image is 216,235 bytes, SHA256
`f006cea5add824c4126afa7f87607efe4b0a56c642711713f253c062794712a0`.
Its compile receipt reports ABI status 0, unchanged source, no forbidden
compiler modules and the original one-MiB output/workspace, 10-second CPU,
20-second wall and 3-second cleanup profile.

The unchanged guarded application observer executed 533 native calls. All 533
matched the independent VM's complete output and workspace bytes; 499 also
compared directly with the exact current reference query predicates.
Cases cover legacy and current valid queries, missing or wrong fields, all
three retained tuples, exact-key-set refusals, qualification-versus-scope and
binding precedence, escaped names and values, malformed frames, old ABI refusal,
arena capacities, Unicode and duplicate-key rules, node/depth/wire boundaries,
and restored prior buffer contents.

The observer retained read-only input, sealed read/execute image pages and
inaccessible buffer boundary pages. All five semantic refusal codes and all
five frame/parser/capacity refusal codes were observed. Comparison took
114.20 seconds and completed with empty stderr. Durable owner
`ai395/1a298db11aa-d253-3c39` finished with exit 0, complete durable output,
confirmed terminal publication, no timeout and no automatic retry.

The author, qualifier and component builder also refused all 12
`-O`/`-OO`/`PYTHONOPTIMIZE=1`/`PYTHONOPTIMIZE=2` entry attempts before creating
output. Full build, comparison, refusal and terminal records are in `receipts/`.

The five original decoder/comparison author files remain pinned separately
from the current B2 producer. Their retained source root is an authoring and VM
reference, not the native compiler or a runtime semantic fallback. The new
image itself performs the query predicate.

The published author inputs normalize only their trailing blank lines. Their ASTs are unchanged. A separate build regenerated the complete HIA source and native image byte for byte; the original 533 native observations remain tied to those exact artifacts. The original observed inputs and receipts are retained without rewriting them. `artifact-identity-join.json` records the original and publication build identities and complete input rechecks; no native cases or producer stages were rerun for this formatting change.

## Reproduction

Use fresh output paths. `build_query.py` takes `--hepta` for the retained author
inputs and `--compiler-tools`, `--compiler`, `--producer-report` and
`--producer-report-sha256` for an already built, byte-pinned B2 chain. It checks
retained B0/B1/B2 images, original budgets and the fixed-point receipt before
compiling one module. `--reference` must name the exact current blob above.

Run the builder with isolated Python 3.14 and `-I -B`. Then run:

`python3.14 -I -B hia/authoring/public_process_retirement_query_v2/qualify_query.py --hepta RETAINED_AUTHOR_ROOT --build FRESH_BUILD/BUILD.json --probe hia/authoring/public_network_inspect_v1/chain-v1/continuation_probe_v2.py --output FRESH_OBSERVATION`

The probe is the unchanged 6,809-byte observer with SHA256
`e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78`.

## Remaining end-to-end dependencies

The public Rust path still dispatches to `runtime::jobs::retire_unobserved_job`.
The selected HIA frontend still returns no tool selector for this name.
This directory does not change the frozen 136-tool catalog, actual 138-tool
inventory, 39 registered routes, or any production/removal qualification.

A complete native retirement path still needs the current v2 fence record
predicate and retained-fence handling; private job-directory and lock identity
custody; exclusive creation, partial-write refusal and file/directory fsync;
post-sync byte and namespace rechecks; and the authenticated controller,
configured-host transport and original START/observation lifecycle.
A successful query does not prove quiescence, historical execution, reverted
business effects, fence durability or permission to remove the original stack.
