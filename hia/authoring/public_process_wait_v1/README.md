# HIA process-wait successor

This successor adds the `process_wait` source route to the existing HIA
observation graph. It retains the read/status gateway and owned body at global
slots **142/143**, selects the new route with frontend selector **45**, and
preserves the original descriptor ownership, delivery, growth and cancellation
protocols. The original source artifacts and their admission readers remain
available for complete predecessor inverses.

The selected source graph has **39 of 136** declared tools registered. Source
registration does not grant installed execution qualification. Public-route,
production-activation, whole-runtime-replacement and old-stack-removal claims
remain false.

## Runtime behavior

The reference behavior is `wait_job` in `src/mcp/runtime/jobs.rs`:

- `host` and `job_id` are required strings.
- `timeout_seconds` is an optional unsigned 64-bit integer. Missing or `null`
  selects 10 seconds; an explicit value is capped at 30 seconds.
- Unknown fields and invalid types retain the typed Serde error behavior.
- The existing binding owner validates the durable job, stored host, profile,
  target, execution mode, directory and native control payload before dispatch.
- The existing complete HIA status owner receives `PJSTQ001` with the bounded
  timeout. Its nested `PJONOQ01` operation remains a status snapshot, operation
  2. The public wait operation is private observation kind 4; kind 3 remains
  invalid at these observation boundaries.
- Successful observation completion freezes a `process_wait` audit event.
  Audit unavailability retains the successful observation with the original
  audit-warning projection. An observation error does not start completion
  audit work.

The typed parameter record uses previously reserved offsets 104, 112 and 120
for the effective timeout, non-null presence flag and original caller value.
Both reference binding and execution reject inconsistent timeout records.
Read/status keep their original field rules and wire shapes.

## Source ownership

| Component | Wait-specific source change |
|---|---|
| Params | Closed wait field set, unsigned timeout, default and cap |
| Binding | Admit kind 4, validate timeout fields, reuse status payload |
| Preflight | Preserve kind 4 through the existing ordered lookup chain |
| Execution | Route kind 4 to the complete status owner and populate wait seconds |
| Finish | Admit kind 4 while retaining completion and audit ownership |
| Completion | Emit the `process_wait` event action |
| Body | Admit kind 4 while retaining the owned observation continuation |
| Gateway | Admit `PJWWGQ01` alongside the unchanged read/status magics |
| Frontend | Recognize `process_wait` as selector 45 and emit its request magic |

`author_params.py` preserves actual copies of the four changed predecessor
functions. `author_components.py` reproduces the selected predecessor functions
from their pinned policy sources, verifies every unselected function, and
reconstructs each complete predecessor HIA source. The frontend remains at 103
functions, 1530 basic blocks and 7390 operations, below the original limits of
128, 1536 and 8192. No compiler capacity limit is relaxed.

The shared gateway preserves the complete original entry except one explicit
request-magic comparison, which now calls the new closed status-or-wait
predicate. Its finish function and `PJOWGA01` child descriptor are retained.
No descriptor or process ABI slot is appended: the expected domains remain
166 direct members, 144 descriptors, 50 observation components and 57 process
slots. Existing absent private routes continue to fail closed.

`retained/INPUTS.json` records the exact historical author inputs recovered from
commit `b39e8324216b1890c6295625cb597a526291e800`. Those files restore missing
source-authoring context; their prior qualification claims are not transferred
to this successor. The separate integration relation records the complete
immediate predecessor at `25f32efe9a51e53d4a1782f7165bddaaab00d635`.

## Native development gate

`build_native_diagnostic.py` performs one reproducible development build and
executes `diagnose_native.py`. The compiler is the actual retained B3 from the
distinct fc5e native campaign:

```text
Hepta commit: fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562
Hepta tree:   6ab49ee3de69690d7a2dd6e0827c2858e005cfb0
B3 SHA-256:   cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03
Observer:     830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30
```

Run from the runtime source root, supplying the physical retained artifacts:

```sh
python3 -I -B authoring/public_process_wait_v1/build_native_diagnostic.py \
  --runtime . \
  --hepta /absolute/path/to/exact-fc5e-checkout \
  --compiler /absolute/path/to/B3.flat \
  --observer /absolute/path/to/native-observer.elf \
  --output /absolute/path/to/new-diagnostic-directory
```

The compiler's original 1 MiB source/output/workspace profile is preserved.
Each emitted image is bound to the actual compilation input, full output and
receipt. Native images are mapped as sealed read/execute memory, and source
buffers and output tails are checked during execution.

The gate executes the HIA gateway, body, preflight, params, reference binding,
record decoder, canonical JSON parser, execution dispatcher, completion owner,
audit projection and pretty printer. Its successful corpus contains:

- 623 completed native component calls, 496 child actions and 809 growth
  continuations.
- 22 read/status parameter and complete-chain comparisons with the actual
  predecessor images, checking full results and effect request bytes.
- 140 native selector comparisons: all 136 declared tool names and four
  near-matches. The probe substitutes only the diagnostic entry; every actual
  selector function is unchanged from the corresponding frontend source.
- Seven wait values covering missing, null, zero, one, 30, 31 and maximum u64.
- 18 refusal/error controls, including malformed typed fields, invalid job
  names, forbidden operation kinds, forged timeout records, unavailable audit
  and failed observation.

Configuration/profile selection, durable registry I/O, completion of the status
operation, wall-clock samples and audit transport are explicitly controlled
endpoints in this gate. It does not execute the complete installed status owner,
SSH, pool selection or production public dispatcher. The retained original
installed gates remain separate obligations.

The fc5e campaign did not pass its complete 60-phase cold qualification in this
environment. This diagnostic therefore does not change the complete-cold tuple,
180-second deadline, trace requirement or production loader admission. Its
receipts explicitly keep those qualifications false.
