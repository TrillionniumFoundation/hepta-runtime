# Actual native Reset roundtrip qualification

This package qualifies the new `weight_reset_scalar_roundtrip` lifecycle on top
of read-only guard PR #376, commit
`050d736c409bb09147ec37cbcc2b3728fd7a2501`. The exact scalar theorem, original
certificate and selected F32 word are unchanged. This work tests native
publication, proof, automatic inverse, cancellation and explicit crash recovery;
it does not report a new model-quality result.

## Observed result

| Gate | Actual result |
| --- | --- |
| Targeted full Runtime library, no default features | 73/73 tests passed; 2,512 tests not selected |
| Actual five-boundary SIGKILL/fresh-process qualification | All five recovered exact original 76 bytes and repeated complete semantics |
| Caller cancellation | Real shared effect fence and single-worker capacity remained held through inverse and completion |
| Clippy, no default features, lib/tests, denied warnings | Exit 0, 52.298 s |
| Clippy, all features, lib/tests, denied warnings | Exit 0, 54.306 s |
| All-feature full CLI build | Exit 0, 207.337 s |
| Actual stdio initialization/discovery/calls | 115 registered tools, nine scenarios, 19 RPCs, all passed |
| Separate client patch/restore calls in that transcript | Zero |
| Official current REA mapping projection | PASS; 29 generator regression tests passed; historical fields unchanged |

The nextest run took 432.729 seconds including compilation; its test summary
reported 31.289 seconds. The build/lint job took 315.546 seconds. The actual
stdio qualification took 3.583 seconds; its complete outer runner took
4.029 seconds. These times are separate observed jobs and are not a training
budget or a claimed measurement of the fixture's assumed edit fee.

All jobs ran in an isolated ROG source/target directory with one CPU, nice 19,
task-local TMPDIR and locked offline dependencies. Compilation had a 6 GiB
limit and checked at least 8 GiB available host memory before starting; stdio
had a 2 GiB limit. No GPU, model fitting, original checkpoint edit, live service
restart, policy relaxation or production adoption occurred.

## Exact identities

| Artifact | SHA256 |
| --- | --- |
| Selected source snapshot, 641 files | `9cd88365dd06930933a853e77ffb72e228de7719720897332a057934cfdd927a` |
| Actual nextest binary, 103,623,592 bytes | `fc4ca97af3ecc8c552a653d47ca75e434855a31ad6f47c8f04538b0bc360dddd` |
| Actual full CLI, 58,209,544 bytes | `c13c065e7bf41976f2f9c7efbdfa126162d016dac8dc727435abb652dea7df4a` |
| Roundtrip named-source identity | `3fb130fc00753d8109c96981cae3294e183c7d286f37f4bfd546dc3112071d14` |
| Read-only guard identity in this successor | `90fb4b940f70f2c3d25e66f174e703841c107ba33ef919c78e176b45dd70ec04` |
| Original unchanged scalar certificate | `c1ceb52331b086d438691ebc7c02c70070424908a29819ae9b0fa5466c2b4a55` |
| Original 76-byte baseline | `19f70a6ed8602783aa620b32aa52a8b284e39cb6580d35c455869c0d9afaa74b` |
| Actual stdio result | `7958f575482089fa0d52c6039e4d9ab9954715525d686fb64fe091103000d0fe` |
| Uncompressed 1,884,082-byte RPC transcript | `2660504b9f6d0b7c87f95b25b7822afa87c89c1c6b0db0e4a0fa9f43a28da633` |
| Retained compressed transcript | `bac588e3f94d5015c2a121a657bf2b62eaac4e72acf880ec998f576e4f35dc14` |

`COMPILED_INPUT_COMPARISON.json` reconciles every selected snapshot byte with
the proposed repository contents. The 641-file directory inventory includes
639 repository files, including the prospective plan, and two independently
checked staging-provenance JSON files retained by PR #376. It is a source
snapshot, not a trace proving the compiler opened every inventoried file.
Named-source identities and complete executable identities are separate.

## Actual interruption observations

`CRASH_AND_CANCEL_V2.json` extracts these records from the retained raw nextest
log. Each row killed an exclusively owned child with real SIGKILL and waited
for its termination before starting a fresh process with the identical request.

| Persisted boundary at SIGKILL | Artifacts then present | Candidate record | Completion record | Fresh result |
| --- | ---: | --- | --- | --- |
| Intent only | 0 | No | No | Rejected interruption; first publication on reconciliation, then exact inverse |
| Candidate publication before candidate record | 1 | No | No | Rejected interruption; exact inverse |
| Candidate record before inverse | 1 | Yes | No | Rejected interruption; exact inverse |
| Inverse publication before completion | 2 | Yes | No | Rejected interruption; inverse authenticated and completion retained |
| Completed record | 2 | Yes | Yes | Entire proof/owner semantics reauthenticated and matched; fixed-fixture acceptance retained |

Every case finished with two immutable artifacts and the exact unmodified
original source. Every completed result was replayed again with full semantic
equality; no proof fields were discarded to make repetition pass. The intent-
only row does not claim that a candidate existed before the kill. Prior killed-
child CPU and incurred external cost remain unknown.

Further actual process tests covered cross-process journal lock refusal,
missing/changed original source, artifact quota refusal before publication,
and restoration of an already published candidate when its original source
was subsequently absent. The last case remained rejected, restored a separate
immutable original-byte artifact, and did not recreate the deleted source.

The cancellation test paused the real operation after candidate publication,
aborted the caller, and observed both unavailable Reset capacity and a failed
exclusive flock takeover of the actual owner fence. Releasing the test pause
allowed native inverse/completion; only then did capacity and takeover return.
This is separate from process-kill recovery and is not a Drop-only simulation.

## Actual registered stdio scenarios

`STDIO_RESULT_V1.json` and `STDIO_RPC_TRANSCRIPT_V1.json.gz` retain complete
requests, responses, wire hashes, registry schema and cleanup observations:

1. Correct `3767bd3f` owner parameter and proof, followed by exact complete
   replay without new artifacts.
2. Certificate with a rebound SHA but forged zero global gap: proof rejected,
   native inverse completed in the same call.
3. Actual replacement word `00004040` (3.0), incompatible with the certificate:
   proof rejected, native inverse completed in the same call.
4. Completed candidate bytes deliberately corrupted: current acceptance and
   current durable-completion validation refused, with no repair/publication.
5. Completed manifest deliberately corrupted: refused without reconstruction.
6. Completed inverse deliberately removed: refused without recreating it.
7. Completed journal record deliberately malformed: explicit tool refusal.
8. Existing artifact-count quota allowed the candidate but refused its inverse:
   the native result reported unverified restoration and retained the first
   failure. Removing only this harness's empty quota directories allowed the
   identical request to recover all original bytes; it remained rejected and
   preserved the first-failure record byte for byte.
9. Agent-supplied proof parameter-word field: schema refusal before publication.

All ordinary publications occurred before deliberate corruption of already
completed fixtures. The harness did not repair those corrupt fixtures and
never invoked separate artifact patch/restore RPCs. The quota intervention
removed only its own empty directories; it did not change a configured quota,
model, proof threshold or failure record. The actual stdio Runtime PID 312667
exited normally with code 0 and was reaped; cleanup reported no errors. Cleanup
does not claim descendant quiescence or perform artifact compensation.

## Evidence, reproducibility and limits

`run_stage_v1.py`, `run_nextest_v2.py`, `run_build_v3.py` and `run_stdio_v1.py`
are the actual executed scripts, with original paths and resource assumptions.
The source-only prebuild update fixed formatting-sensitive ownership audit
spelling, gated Linux-only imports and simplified a result conversion before
the first compilation. No Rust test or stdio attempt failed in this successor
qualification. Two later read-only status queries transiently lost their SSH
connection; `EXECUTION_RECEIPTS.json` retains those observation errors and the
successful terminal observations. No execution was retried for those errors.

The local no-default test filter and lib/test clippy checks do not replace
repository-wide exact-head and prospective-merge CI, release binaries/examples
or integration coverage. Those remain independent PR gates. The existing
read-only guard PR retains its own original qualification and preparation
failure history; it is not relabeled as this successor.

The fixed law, assumed edit fee and selected scalar are unchanged. There is no
market-law authentication, measured trading net value, all-network optimum,
training comparison, active-model rollback, automatic incumbent adoption,
background reconciliation daemon or cross-version journal migration claim.
Compensation may fail under real quota/I/O/corruption constraints; such results
remain unverified and cannot be accepted. SIGKILL tests cover the five named
boundaries, not all kernel or physical power-loss interleavings. Production
pause hooks are absent; the SIGKILL test binary and full CLI are separately
identified. Same-UID privileged tampering and future mutation are not excluded.
