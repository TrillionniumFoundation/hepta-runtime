# Private HIA observed inventory lease transition

Exact original Runtime a18a0db39a02c1d2ab79e27168cd7b43bcb520d4 and
Core 804e19ddb20f96d9b4bcc5eac35ea0e561ba8701. This is an independent
experiment outside the selected production HIA source closure, atop the
private selected snapshot and owner-prefix experiments.

The independent Rust fixture executes the exact original
Snapshot::expired, lease_status, lease_value, consume_validation,
SourceProof::with_lease_fence ordering and Budget::check. It owns actual
disposable Mutex/AtomicBool state (including real lock poisoning).
An observation-only Instant wrapper delegates every sampled now, ordering,
saturating duration and elapsed measurement to actual std monotonic time,
records the resulting samples relative to one fixture epoch, and does not
substitute a simulated clock. The original with_lease_fence body still
calls capture gate, directory/source and budget checks in its exact order.
Only physical gate/directory/source return facts and bounded response result
are supplied by private fixture adapters, not a real source owner. The
fixture never reads or changes user jobs or physical source authority.

The HIA component takes the exact observed typed old state/time/facts and
returns the original candidate transition, using imported original native
scalar helpers. It preserves strict no-renewal behavior; captured initial
expiry/ordering before the fence; original projected gate and real budget
refusals; inner lock/expiry/invalidation; checked renewal; bounded response
refusal; after-response budget; final old-anchor expiry; and only then
eligible captured commit. Captured errors inside the original fence
invalidate, but initial ordering refusal and strict finish error do not.
Response candidate lease fields remain distinct from the committed state.

## Observed ABI

The fixed input frame is 184 bytes, unsigned little-endian words:

| Offset | Observation |
| --- | --- |
| 0 | Magic PJLCQ001 |
| 8,16,24,32 | Captured mode, initial lease poisoned, initial snapshot invalidated, initial source invalidated; 0/1 |
| 40,48 | Original created/old validated observed epoch-relative ns |
| 56,64 | Original old Unix anchor ms and renewals |
| 72,80 | Original completed validation observed ns and interval completed Unix ms |
| 88 | Initial actual Rust now observation ns |
| 96 | Projected gate refusal 0 none /1 read /2 directory /3 capture |
| 104,112 | Actual pre-finish budget elapsed and effective limit ns |
| 120,128,136 | Actual observed inner poison, snapshot/source invalidated facts (0/1) |
| 144 | Inner actual Rust now observation ns |
| 152 | Projected bounded response refusal 0/1 |
| 160,168 | Actual after-finish budget elapsed and final actual Rust now ns |
| 176 | Reserved zero |

Observations not reached in the original branch remain zero. The output is
96 bytes: magic PJLCR001, status, invalidated, captured commit candidate,
next validated ns, next Unix anchor, next renewals, response called flag,
response policy (0 strict/1 captured), remaining ms, response Unix anchor,
and response renewals. Status 0 success, 1 lease unavailable, 2 expired or
invalidated/validation-order refusal, 3–5 explicit projected physical gate/
directory/capture refusal, 6 actual original time-budget error, 7 projected
bounded response refusal, 8 original renewal counter exhausted.
Malformed ABI or short 96-byte output refuse without output mutation.
Workspace is not used. This is an observed transition, not a write to any
actual source/cache owner; no computational result carries adoption or
lease authority.

## Actual verification

Generated HIA 7 functions, 77 blocks, 396 operations; actual fresh compiled
Selfhost image from the same-pair B1=B2 fixed compiler and original hosted
Direct with its unchanged 1 MiB ABI. Independent exact original Rust 1.95.0
locked source reference (38 lock-identical deps; 27 actual verified available
archive hashes) built in an isolated offline Cargo home and target, both
removed after retaining receipts. Actual original state transition and
typed response comparisons: 30 sequences / 36 transitions, 9 successful
captured commits and 23 failures; 63 actual observed clock samples and 29
actual budget samples. Both backends passed 36 exact original comparisons
and 292 ABI controls each (328 calls). Native result state is fed back
as the next original sequence input and independently checked.

Real budget-before-response refusal, real budget-after-finish refusal and
real old-anchor expiry-after-finish all preserve the previous lease state
and invalidate as original. New/older/new validation renewals are exactly
8/8/9 (no backward renewal); failed finish invalidates subsequent use; an
initial future validation refusal does not invalidate the fixture's next
valid original consumption; strict finish failure leaves state uninvalidated.
Original poison, overflow and all projected fence refusal stages preserve
original priority.

To reproduce, supply exact original clean Runtime/Core checkouts, exact
prior #588 original reference receipt (derived lock unchanged), #586
published projection native test helpers and actual #586 same-pair compiler
evidence, original isolated Rust1.95 toolchain/local registry:

```sh
python3 -I -B author.py --runtime /exact/Runtime --hepta /exact/Core --output /new/lease-source
python3 -I -B build_reference.py --runtime /exact/Runtime --prior /prior/actual-fingerprint-reference \
  --toolchain /Rust1.95/bin --registry /local/verified/cargo/registry --output /new/lease-reference
python3 -I -B qualify.py --runtime /exact/Runtime --hepta /exact/Core --reference /new/lease-reference \
  --projection-sources /published/projection --projection-evidence /prior/actual-projection-proof \
  --output /new/lease-qualification
```

No real physical gate, original-byte source liveness, durable pending worker
ownership, actual owner adoption, ordinary installed MCP entry, or production
registration is supplied by this result. The original HIA source/registry
and all product activation flags remain unchanged. No machine binaries
are published.
