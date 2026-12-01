# Completed public F32 transaction: authenticated HTTP cold re-entry

## Result

The one new public-fixture control completed all 10 gates. Its official job and the separately frozen read-only artifact recovery both ended successfully. Three distinct Runtime HTTP server processes were reaped with exit code zero and an ECHILD cleanup observation.

This closes **completed-transaction cold re-entry under the same test credential**, with the original source file deleted and the retained session snapshot still present. The initial roundtrip had already created both candidate and inverse artifacts before its process was stopped. The two cold recovery calls authenticated and reused that completed journal and the existing inverse artifact. They did not create a new candidate, replay parent or candidate forwards, or exercise recovery from an interrupted publication.

## Execution and immutable bytes

- Control source: `ac688ca78b12dfe02037f81b1b6da4ae66cdc01a`.
- Official control: run `46573925223`, job `142391560861`, attempt 1, success.
- Fixed original build: run `46560497433`, source `72782bc224f14bf827adf6d6b06ae28bfe91282b`. No new Runtime build or old qualification was run.
- Executed root ELF: 29,189,264 bytes, SHA256 `4d51ff7a1361b8dac765ff83e9488e36871aa0a8d3bdff716102b8ded086dfb8`.
- Original official control artifact: 60,384 bytes, SHA256 `664501c3443585b9ef3a1147bb25f9888c4d9f9ebd9106499fba0e6a867928e8`.
- Nested original control ZIP: 170,658 bytes, SHA256 `2da2a7ce415966baee978872d1ed3c4c70b37ccf9d27b58b1e67d6ab63d51e75`.

`ORIGINAL_PUBLIC_CONTROL.zip` is the exact original official artifact, not a repack. It contains 18 outer members, including the original 112-member inner ZIP. The readable `.original` extracts in this directory have identical complete bytes to their archived originals.

## Observed lifecycle

1. Initial process A opened the newly generated 240-byte fixture and completed one native session-bound F32 roundtrip. Candidate and inverse complete bytes passed their expected SHA256 checks.
2. After the completed response, A received SIGTERM and was reaped. Only then was the fixture's source path deleted.
3. A distinct process B, using a different newly generated test credential, submitted the same frozen recovery request against the same retained state and policy. The complete original SSE response contains the exact native refusal: `model session does not match its owner, current policy, schema or identity`. Generic MCP failure was not accepted as proof of this gate.
4. A third process, using the original A test credential, recovered the original completed journal twice. The authority, original intent and inverse-artifact identity remained the same. Each call performed the admitted tiny restored-head readout, producing `[[1.5, 1.5]]`.
5. All three servers exited and were reaped. The retained-file inventory before and after cold re-entry is byte-identical: 2,726 bytes, SHA256 `85d24a2bfdcd69b7156da279246e0fa07b18bead074f2137d561f1a57c1fd264`.

The full inverse is the original 240-byte fixture, SHA256 `7cc61b2316aafb92104f7791324ed0b59ab3c1c58501b5d5d8da6ffa610ede1c`. The altered candidate SHA256 is `bb58d825cac28a240c8cab14247a2140a5e6c649eeafafb4b14b2a2f6a70b549`.

## Independent readback

The separate official reader source is `663bf932ac7fc050ecf6b7a14e97e3b57d16dd66`; run `46574813794`, job `142394542688`, attempt 1, success. It authenticated the original run/source/artifact identity, downloaded the fixed artifact once, verified whole ZIP and every member's CRC, size and SHA256, checked the completed control/owner/server chain, and returned all original bytes in 169 bounded base64 frames. It made **zero Runtime invocations and zero control or model calls**.

V8 independently decoded 131 complete objects and checked every SHA256. It checked both ZIP central/local structures and all 130 member CRC/size values. All 112 inner entries use STORED compression, so their original ZIP payload bytes were also compared literally. Outer DEFLATE decompression was performed by the independent frozen Python reader; V8 does not claim to implement that decompressor.

The original result's `independent_readback: false` flags remain untouched because they truthfully describe its earlier production stage. The later readback receipts establish the completed downstream verification.

A V8-only follow-up initially attempted to JSON-parse the original SSE envelope. That read-only parsing error is preserved in `readback/V8_READER_R1_FAILURE.json`; the corrected verification reads the original SSE data field. No Runtime, control or science was repeated.

## Work and cost

The control recorded one roundtrip, two completed recoveries, six tool calls (five successful and one precise denial), 12 RPC submissions/responses including initialization, and five tiny source-bound F32 readouts. Two entropy calls generated temporary test credentials. Original checkpoint, graph, H, DP, solver and scientific-entropy counts are all zero.

| Measured scope | CPU seconds | Wall seconds |
| --- | ---: | ---: |
| Official controller self, including original build-artifact authentication | 0.527242221 | 4.531063740 before final receipt |
| Controller's complete waited external process, inclusive of owner and descendants | 0.568415000 | Nested within controller wall |
| External waiter's owner subtree | 0.512525000 | 0.673026151 |
| Qualified worker subtree, including reaped HTTP servers | 0.372298000 | 0.524062746 |
| Separate independent read-only recovery | 0.111964431 | 1.479769756 before final receipt |

Controller self and its waited external process are disjoint. Owner/worker/server quantities are nested and must not be added again. Original final encoding/upload/official-cleanup tails and the independent reader's final encoding tail remain unknown. V8 byte-review CPU was not measured.

## Public-data boundary and remaining gaps

Every raw HTTP authority/session/journal/artifact identity in this artifact belongs to this newly generated synthetic control. No user checkpoint, live configuration, user credential, private-host locator or Library identifier is included. Test token values were excluded, scanned before packaging, and deleted only after complete reap. Their hashes and exclusion receipt are preserved. No raw evidence was redacted or rewritten and then relabeled original. Full original job logs passed the identity and secret/locator checks; full GitHub API actor bodies were not republished.

The original primary-machine plan executed zero controls because that environment was unavailable. The official Actions execution has its own identity and profile. Its success does not upgrade an old primary profile.

This result does **not** establish abrupt-process-crash recovery, interrupted-write/publication undo, recovery after retained-store loss, Fixed-B model cold recovery, a writer handoff, live rollback, model quality, or production adoption. It leaves the old registered transaction and numerical/quality evidence unchanged.
