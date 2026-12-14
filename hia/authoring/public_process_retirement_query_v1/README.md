# Native validation of the observed retirement query

This directory implements the pure `_retirement_validate_query` semantics of the currently observed `process_retire_unobserved` helper in HIA. The candidate is a private component. It does not register a public tool, open a job directory, acquire a lock, create a retirement fence, execute a workload, or replace the deployed service.

## Reference and scope

The exact reference is the 15,970-byte `launch_retirement.py` recovered from the freshly observed selected Mac binary. Its SHA256 is `eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef`. The parent contract-observation directory records the selected binary and manifest identities. This is an observed local successor, not an assumption that the current Runtime main branch already contains the tool.

`reference/launch_retirement_observed.py` retains the complete original source. The qualification executes only the unchanged ASTs of `_retirement_fail` and `_retirement_validate_query`, with their original constants and Python regular-expression semantics. None of the original filesystem functions executes during this comparison.

The HIA component preserves both original query modes. Observation mode validates the four original binding fields and permits extra fields. Management mode additionally requires exactly the original eight keys, a literal boolean acknowledgement, the original launch-unknown state and old-START helper identity, and the original host-alias grammar. The original error precedence remains: non-object, invalid original binding, then insufficient explicit management scope.

Directory validation preserves the original `split` behavior. Empty path components are permitted; exact `.` and `..` components and an incorrect `jobs/job_id` suffix are rejected. Unicode, newline and NUL in a preceding directory component retain their original pure-query behavior. A successful query is not a filesystem-path admission; the later original directory owner still has its own requirements.

## Private ABI

The input is `HRLTQ001`, followed by three little-endian u64 values: version 1, management mode 0 or 1, and the JSON byte length. The exact JSON bytes follow the 32-byte header. Output and workspace are each exactly 131,072 bytes. The returned u32 is 0 when the original query predicate accepts; 16, 17 and 18 identify the three original query errors. Separate declared codes identify malformed framing, capacity, JSON syntax, node/depth limits and duplicate keys.

The output is the existing decoded native JSON arena. It is private intermediate data, not a public response or execution capability. Callers must check the returned status before using the arena. Semantic or parser refusal can leave decoder scratch in the mutable buffers; it grants no successful query admission.

The retained strict JSON decoder is included through the existing bounded-slice author used by compiler selection. It rejects decoded duplicate keys within each object and invalid Unicode scalar values. This private profile admits at most 65,536 JSON bytes and 512 nodes, with the original preflight maximum-depth setting of 64. The retained algorithm checks `depth > 64` before entering each value: 64 nested arrays containing a scalar are accepted by the parser, 65 containing a scalar are refused, 65 nested empty arrays are accepted, and 66 empty arrays are refused. These exact boundaries were observed; the retained parser was not changed.

The equivalence domain is ordinary Unicode-scalar JSON values. It does not claim all arbitrary Python objects, lone-surrogate Python strings or unbounded internal query sizes. These limits are explicit component boundaries and do not change the public tool contract. A legal JSON number such as `1e9999` remains permitted in an ignored observation-mode field; the parser separately refuses nonstandard `NaN` and `Infinity` literals.

## Actual validation

The 151,710-byte HIA source has SHA256 `337d9eb01e6a8bf9596c0983bf0938515bbf84c4389c9a8c43217098569ab551`. It contains 31 functions, 575 blocks and 2,493 operations, within the existing native compiler budgets.

The fixed development B3 compiler actually produced a 192,396-byte image with SHA256 `66c894c707162ef04bf69aef999d7e3a6d93b880b9962321e17181a8e106b03f`. The compiler is 646,696 bytes with SHA256 `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`; its original one-MiB source/output/workspace profile is unchanged. It remains a development compiler and does not confer installed or production qualification.

Qualification completed 296 actual native calls. Of these, 263 compare the accepted value or exact original error class against the two unchanged Python reference functions. Every one of the 296 calls also compares the complete output and workspace against `IndependentMachine`, including nonzero initial buffers and five calls that restore preceding buffer bytes. The remaining 33 calls cover the private frame, capacity and parser boundaries rather than claiming a corresponding original Python predicate domain. This does not claim persistent physical buffers across separate native subprocesses.

Controls cover missing and incorrectly typed fields, ASCII identifiers at their original limits, lowercase digests, directory-component and suffix behavior, unit identity, literal-boolean acknowledgement versus numeric and string alternatives, the four-binding-key observation mode, wrong management fields ignored in observation mode, exact eight-member key sets, reordered and escaped known keys, decoded dot segments, raw non-BMP UTF-8 and surrogate-pair spellings, nested duplicate keys, framing, malformed UTF-8/JSON, exact and exceeded node/depth/wire limits, and output/workspace extents. The observer uses the unchanged guarded application observer already retained with the network chain; its source is independently pinned.

`receipts/native-equivalence.json` is the complete 218,073-byte report, SHA256 `525629835bbbdaab977b12038bb7f81a1c655dd648c37799e9fc1cb47494b4cb`. The durable job `1a2737e5ab1-10ced-17379` finished with exit 0, complete durable output and a confirmed terminal publication. Per-call inputs, buffers and receipts remain at `/home/qq/hia-runtime-retirement-query-8a2b-v3/native-equivalence-v2`. Build job `1a2737d7bfb-10ced-17367` also has a confirmed successful terminal state.

The preceding 220-call / 197-original-comparison report is retained unchanged under `receipts/historical-v1`, together with its exact author, qualifier, composition and job inputs. Its 161,971 bytes have SHA256 `cdef5a3eb3247ca7742c58df22d00ebd480203bdf0f111d36327333d5db51544`; its job was `1a2737013bb-10ced-17206`. Independent source review then identified a missing direct comparison-table author pin and the additional boundary cases above. The corrected author regenerated exactly the same HIA and native image bytes before the expanded qualification.

The first authoring attempt failed before native compilation because the lookup-table author required its existing `match_word` helper. That failed attempt is retained separately. The completed v2 source includes the helper; no expected reference result, original predicate or compiler budget was changed.

## Reproduction and remaining integration

`author_query.py` accepts `--hepta`, the exact observed `--reference`, and a fresh `--output` directory. It pins five direct decoder/configuration/comparison author files by their Git blob identities, including `generate_hia_mcp_request.py`. This does not claim that every transitive assembly or development dependency is sealed. `qualify_query.py` accepts `--hepta`, the exact new `--build` report, the unchanged network-chain `--probe`, and a fresh `--output` directory. Both entry points reject optimized Python before imports or side effects; all eight -O/-OO/PYTHONOPTIMIZE entry attempts were separately observed to refuse.

The next owner must preserve the original directory and lock identities, immutable exclusive fence publication, fsync and post-sync revalidation, fixed old-START identity, idempotent reconciliation, and separate historical-unknown and current-fence results. The outer MCP input/schema and controller binding, durable OS behavior and final installed native route still require integration and qualification. None of this component's successful query comparisons authorizes removal of the original helper or changes a public qualification flag.
