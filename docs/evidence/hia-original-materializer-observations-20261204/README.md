# Original materializer: complete observations and unchanged gate

This is a retained observation of the exact original Runtime materializer. It is not a replacement reader, a native product run, or a pass of the original 900-second aggregate gate.

## Original observations

The instrumented source is commit `080ea5b8ae3910db637cd11170ad6ec7ad092cd8`, with the underlying fixed Runtime input at `0a7727ea05da105dc13269b87c437d8f38c682f3`. GitHub run `47361699854`, job `145140661974`, completed once. Its artifact is `15854438399`: ZIP 4,470,197 bytes, SHA256 `875316ecfa8bc4f114ae5333d0c55a6c960c2552dbaa20f938872d2a590c968a`. All eight original members (22,044,124 uncompressed bytes) were read fully with CRC and SHA256 checks. `ARTIFACT-READBACK.json` retains every original member identity, including the complete 7,120,451-byte source inventory, 14,240,686-byte prepared inventory, source map and binary pstats file. The original artifact retains those larger members; this child retains the complete raw textual execution result, function profile and stdout without editing their contents.

Normalization took 14.640600422 seconds. The instrumented materialization took 401.384738810 seconds in its parent observation and 401.265060987 seconds inside the child. Terminal verification took 7.275957008 seconds; cleanup took 0.006806326 seconds within the original three-second allowance, with exit zero and the original ECHILD confirmation. The timestamps and cleanup fields remain in `RESULT.json`.

The cProfile observer covers the outer process only. Its subprocess wait totals 328.355652706 seconds; this is a wait interval, not CPU time attributed to the parent. The five outer snapshot calls total 59.815606597 seconds. Within that scope the original path-resolution and relative-path work is substantial. This does not measure the functions inside the separate nested materializer processes, and none of these instrumented timings is an uninstrumented performance comparison.

## Independent source review

`inspect_original_call_sites.py`, `CALL-SITES.json` and `STATIC-REVIEW.md` are the complete independently read static audit. The successful call graph has at least 51 explicit snapshots: preparation 5, inode 5, workflow 5, upload 11, routes 11, writer 7 and current 7. Historical admission has three additional complete pin passes; copies, complete-domain admission and terminal rechecks add further reads. These are source-derived call counts. Domains differ, so multiplying 51 by the initial 1,040,665,635-byte selection would be unjustified.

`STATIC-SOURCE-READBACK.json` binds 436 complete source files used for this investigation. `ORIGINAL-MODULE-WORKSPACES.json` separately preserves the physical module/workspace readback from original native run `47337674991` and artifact `15842472811`; it does not belong to the instrumentation run. The former prepare job was cancelled by its original 15-minute ceiling. Its partial module and cold receipts remain partial evidence, not aggregate qualification.

## Result scope

The new fresh scanner and its fixed complete-input ABBA diagnostic were added separately in parent `a9058367cfba777d7b372155e698b462a2a2bc83`. That diagnostic is run `47372805025`; no sample outcome is asserted by this evidence child. No original projection reader, original test, admission check, budget or production source in the parent is changed here. A future optimized execution domain must bind the actual new complete source bytes into its own owner, source relation and terminal verifier, retain all original checks, and pass the original aggregate gate on an exact candidate before being called qualified.
