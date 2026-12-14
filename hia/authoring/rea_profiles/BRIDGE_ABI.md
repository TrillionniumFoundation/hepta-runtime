# Installed REA profile projection

This source package implements the original `rea_static_profiles` handler from
runtime commit `d3d75c30719db966b004756f610007a7c723729e`. Its original tree is
`612e145…`; the full source identities are in `INPUTS.json`. The package adds
the public continuation owner and value owner, and replaces four installed
configuration owners without changing their previous operations.

## Closed source graph

| Role | Global slot | Children | Source |
| --- | ---: | --- | --- |
| Public REA profiles gateway | 92 | 91, 11, 93 | `gateway-native-v1/public_rea_profiles_gateway.hepta` |
| Original empty `HostListParams` | 91 | none | Existing qualified `weight_profiles_params.hepta`, unchanged |
| Installed configuration owner | 11 | Existing configuration graph | `config-native-v1/config_rea_profiles_owner_span.hepta` |
| REA profiles JSON and original profile SHA256 | 93 | none | `value-native-v1/rea_profiles_value.hepta` |

The frontend selector is 20; its local child 20 selects global slot 92.
Two new direct HIA owners extend the qualified 188-source graph to 190 sources,
140 direct owners, 144 physical images and 94 global slots. These are intended
integration counts, not a claim that the integrated public transport has passed.

## Public continuation

`HRPGQ002` and `HRPGQ003` retain the original extract gateway's complete request
layout, metadata handling, workspace growth, generation ownership, completion
delivery and output framing. The workspace marker is `HRPGS001`, and the action
marker is `HRPGA001`. The gateway executes three ordered children:

1. The unchanged empty, unknown-field-denying original `HostListParams` owner,
   using `HWPPQ001` and `HWPPR001`.
2. Installed configuration query 16.
3. The REA JSON value owner, with the complete private typed snapshot returned
   by the installed configuration owner.

Completed children are retained across output and workspace growth and are not
executed again for delivery. The final `HRCFGM01` response has the existing
status meanings: 0 is success, 1 is disabled configuration, and 2 is a typed
parameter error. The gateway preserves the original 32-byte return convention
with payload extent in the header.

## Installed query 16

All integers are little-endian u64. The exact input is 24 bytes:

```
HRCFGQ01 | 16 | 0
```

No trailing bytes, options, user path, profile name or external pointer are
accepted. With no installed configuration, the original disabled error is
returned. With installed configuration, the output is:

```
HRCFGM01 | status=0 | diagnostic=0 | payload_size
HRCFGI01 | operation=3 | arena_size | complete installed typed arena
```

The total output is `56 + arena_size` bytes. The installed arena is copied from
the retained immutable configuration state. The query introduces no write to
that state, no filesystem re-read and no remote operation. Original configuration
operations 0–15 are preserved by a complete inverse proof against the prior
source. The existing mechanical transport guard is extended from 8 to 16 only
in the test fixture; its inverse returns the complete original boundary source.

This arena is a private edge between fixed, source-owned components. The public
handler returns only the original profile summary fields. It does not return
the arena or expose a raw configuration query. The private arena includes the
original profile paths required for the exact `serde_json::to_vec(profile)`
identity hash, while the public summary retains the original redaction.

## Value and schema owners

The value owner accepts only `HRCFGI01`, operation 3, and the exact declared arena
extent. It retains the original arena admission, typed serializer, quoted string
writer and SHA256 implementation. The original serializer is used in hash mode
for every individual profile, preserving struct order and skipped optional
fields. The final JSON matches the original sorted JSON object and BTreeMap
profile order, including nested Java and Ghidra engine objects.

The original target includes the `instructions` operation. The three schema
owners add the thirteenth enum descriptor and its literal. Ghidra bridge revision
2 admits it; no revision, revisions 3 and 4, invalid revisions, other providers
and duplicate operations preserve the original validation order and messages.
The old 6,491 typed and 2,063 semantic input/output corpora remain unchanged.

Do not change the historical `scripts/config_schema.py` enum table to regenerate
those old corpora. `author_schema.py` derives the new owners explicitly from
the pinned historical schema and records complete retained-function inverses.
The current target's other configuration changes are outside this projection's
claim and remain separate migration work.

## Completed component and installation gates

The fixture uses the unchanged original Rust provider types, profile function,
profile validation and engine validation, with the original target Cargo.lock
versions and checksums. Only configuration installation is a test fixture. The
local compiler is Rust 1.96.0; this is not an original-target toolchain rerun.
Initial unpinned transitive resolution was rejected before compilation and is
retained in `reference-v1`. The successful original-lock build is `reference-v2`.

| Gate | Observed result |
| --- | --- |
| Original configuration corpora | 6,491 typed + 2,063 semantic cases passed, unchanged input/output bytes |
| Native value and policies | 40 complete JSON matches, 54 original serialized-profile SHA256 matches, 29 original policy refusals |
| Exact parameter type | 30 fresh original Rust parameter refusals matched the retained owner |
| Value boundaries | 24 short-output refusals, 24 workspace growth cases, 24 output growth cases, 16 exact-capacity results, 161 input ABI refusals and 4 arena-header refusals |
| Installed configuration | 70 real native processes, 40 complete JSON results, 29 startup refusals, 200 retained old queries and 240 malformed-query refusals |
| Installed custody | 80 lock-retention and 80 EOF-release observations; configuration-file changes did not alter the installed snapshot; descriptor sets unchanged |
| Gateway continuation | 160 complete original values, 6 typed refusals, 2 disabled results, 166 retained completion deliveries, 30 foreign-continuation refusals, 12 bad-child refusals and 57 initial ABI refusals |

The gateway gate consumes the complete bytes recorded from real installed-owner
processes. It is a component continuation gate. Real public MCP transport,
concurrent health dispatch, original writer regressions and target-host execution
still require the integrated 190-source candidate. Neither whole-runtime
replacement nor old-stack removal is asserted by this package.
