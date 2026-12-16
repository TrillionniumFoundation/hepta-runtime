# Root execution sequence — NOT DISPATCHED

The package never selects or edits an existing Runtime configuration. Source preparation and the 12 stdlib controls are complete; real Rust qualification and all four native calls require root review.

## A. Isolated real crate

Restore a new copy at a task-owned parent named `wsp_f64_native_chain_bridge_...`. Its Git HEAD must be `24cba573db2a3f51efeb622ba37647ce32ec0b66`, with the already qualified34 overlay restored from original bytes. INSTALL_SPEC checks 15 exact old file pins, the original owner_contract plus its one rmcp schema import, and public module exposure. The old actual tree is never an installation target.

```text
python -I -B INSTALL_ISOLATED.py --isolated-crate NEW_COPY --source PACKAGE --spec-sha256 INSTALL_SPEC_SHA
```

Run Rust build/tests only through the repository's existing `ssh dev` route. Keep source-format changes, actual compile profile, binary SHA and original outputs as new evidence. No global registration or existing config is altered. Minimum relevant commands inside that independent copy:

```text
cargo +1.95.0 test --locked --offline --all-features --lib --no-run
cargo +1.95.0 nextest run --locked --offline --lib --all-features --test-threads 1 --retries 0 --no-fail-fast -E 'test(f64_native_chain)'
cargo +1.95.0 build --locked --offline --all-features --example wsp_f64_chain
```

Expected **new** test count is 25 (6 artifact,4 journal,5 packet,6 rollback,4 owner). These are real code tests and synthetic pure controls, never positive native terminal fixtures. Existing34/old qualification need not be repeated to label the new25 PASS. Full project fmt/clippy/no-default/release obligations remain distinct and cannot be claimed from these commands.

Do not infer a runnable `dev` route or actual new binary from this source package. Root must bind their actual evidence. Use prior opt-level0/codegen16 profile if explicitly retained; no forced memory setting that reintroduces the old compiler OOM. Compile and native execution are separate budgets.

## B. Fixed original byte custody

Inputs: `history/` contains all34 exact HISTORY_PINS originals with their old relative paths; `ROOT_FULL_REVIEW.json` is6725B f1a49a7f...; `parent.json.gz` and `candidate.json.gz` are the fixed A/AXIS1 originals. No original source/model is generated.

```text
python -I -B -c 'import runpy,sys; sys.path.insert(0,sys.argv[1]); sys.argv=sys.argv[2:]; runpy.run_path(sys.argv[0],run_name="__main__")' PACKAGE PACKAGE/materialize.py --inputs INPUT_ROOT --history-pins PACKAGE/HISTORY_PINS.json --out NEW_PREP_ROOT --transaction-directory NEW_LOCAL_TX_ROOT --remote-stage NEW_ROG_STAGE_ROOT --namespace wsp-f64-native-chain-axis1-5177-v1 --owner-closure-sha256 ROOT_QUALIFIED_CLOSURE_SHA
```

All paths must be absolute. The explicit bootstrap admits only the sealed package directory for its local worker helper: isolated Python otherwise omits the script directory. This exact bootstrap was checked with --help only; no private input or native call was consumed. The resulting PLAN pins the input copies, seven remote members and four exact ProcessStartParams. The operator closure SHA must refer to root-reviewed actual source/binary/policy qualification, not a guessed or zero digest. No private materializer execution has occurred in this package.

## C. Seven-file byte stage and independent preflight

REMOTE_PAYLOAD.json is private because specs contain whole196-word buffers. Root may stage it using the generated source at the normal configured ROG host. A process_start template is in REQUEST_TEMPLATES.json; it is not ready for dispatch until the exact raw payload SHA and source are filled and reviewed.

The scientific/native worker always executes the real 3.12.16 ELF pinned869ff4...; no NumPy/Actor is imported. Python hardlinks are permitted only for this whole-image read-only identity, not writable evidence.

After remote stage exact readback:

```text
target/debug/examples/wsp_f64_chain preflight NEW_PREP_ROOT/PLAN.json PLAN_SHA
```

Preflight creates only local custody/plan records and calls no Runtime host/native function. Root reviews that result and the complete PLAN before native GO.

## D. One operator plan, four original keys

```text
target/debug/examples/wsp_f64_chain advance NEW_PREP_ROOT/PLAN.json PLAN_SHA ROOT_PRIVATE_CONFIG CONFIG_SHA ACTUAL_RUNNER_SHA
```

The normal Runtime configuration is loaded and validated. Its controller state must be in an independent task-owned `wsp_f64_native_chain_bridge_...` directory. Existing host policies/credentials/routes must be preserved; an active production owner state cannot be reused. No config path is guessed here.

Worker CPU5/hard6,AS256MiB,alarm8,host timeout12; each native output≤16KiB. Operator bounded future270s, suggested external owner300s/1CPU/1GiB/CPU60. Its child jobs retain their original owner/timeouts even if the observing process times out. On PENDING or error, use the **same PLAN** and only observe existing keys. Reentry cannot resubmit any prior intent. No production pointer or active model service is ever changed.

Completion requires all4 authoritative original observations and full inverse plus real ROLLBACK. Copy every original stream, claim directory, request and complete record. If any stage is UNKNOWN, incomplete or conflicts, keep the failure; do not replace a key or remove a claim.

This version cannot accept BP3 ordinal9 or any newly successful child by merely changing model pins. It deliberately binds AXIS1 retained authority. A new child's complete gates and fixed native-risk source require an explicit later source/authority amendment.

