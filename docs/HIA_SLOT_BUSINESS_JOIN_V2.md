# Private mixed-compiler HIA slot observation join v2

This diagnostic extends the previous private target-map v2 experiment, not the
production native bridge. Exact Runtime input is
`747ae6648f3e7b58671a55b9d77b3a55fac48d34` with Core input
`4ba019a06df249b8dbe0968d09d0ff1dc79c3291`. A private transport receipt from
`diagnose_hia_slot_target_prototype_v2.py` is explicitly bound by SHA-256; its
source, generated native image identities, actual compiled map and fresh B1/B2
compiler identities are checked. No installation manifest or production
selection is created by this diagnostic.

## Distinct compiler owners

The bounded selfhost classic compiler compiles current journal,
slot ledger, slot result, HTTP session and MCP reply source into actual fresh
native code. It refuses the complete current SDK and input/output Agent schema
sources with `UINT32_MAX`. Those three exact unmodified HIA programs are instead
compiled through the original hosted Direct machine backend using its unchanged
1 MiB borrowed-byte ABI profile. This is a private **mixed-compiler** composition;
it does not qualify a selfhosted SDK/schema, the original G3 service, current
cold chain or a broader foreign-buffer extent.

## Actual original-wire observations

The original 14 selected `SlotStatusCases` test bodies remain unchanged.
Only the private `invoke` adapter is replaced. Every request executes the real
native private dispatcher and full gateway; the resulting `HHIPQ002` source
bytes and original argument spans run through the actual Direct-native SDK,
selfhost-native HTTP session and Direct-native input schema. SDK ordinal 15,
service ordinal 16 and public schema ordinal 12 remain distinct. The original
journal business function is adapted only at its dependency injection site;
its full source inverse is checked. It executes native journal, native ledger
and native slot result over the actual original hosted SQLite state and
transactions. Reference decision/result fallbacks are guarded. The raw actual
business response passes the complete Direct-native output schema and the
actual selfhost-native MCP reply renderer, with full outer response bytes
compared against the retained independent oracle. No business response is
fabricated or substituted.

The tests cover absent and generation-zero slots, same-key replay after update
and restart, changed target/catalog conflicts, generation/epoch ABA, concurrent
WAL observations, nested transaction and failed-read cleanup, missing/null
version, unsigned decimal limits, and refusal to reissue an unconfirmed original
request. Request/lease/adoption semantics remain those of the original source.

## Remaining boundary

The generated service request is consumed by this explicit private fixture, not
by the real fixed embedded service process child 0. The latter still needs a
matching complete current 12-tool service executable, ordinary dispatch/audit,
physical original-owner transport, installed worker and cold qualification.
The fixture never fabricates an `HHICP001` child-completion frame. SQL/object
transport and inner business methods remain hosted. It cannot grant production
registration, default routing, deployment or adoption authority, and it does not
qualify old-stack removal. In particular the current native compact service
still does not register `hia_slot_status`.

## Reproduce

Run the previous private target-map v2 diagnostic first; retain its full private
output, including `PUBLIC_SUMMARY.json`, `REPORT.json` and native image receipts.
Then use explicit source checkouts and the actual summary SHA-256:

```sh
python3 -I -B scripts/diagnose_hia_slot_business_join_v2.py \
  --runtime /absolute/path/to/Runtime-747ae664 \
  --hepta /absolute/path/to/Hepta-4ba019a0 \
  --transport /absolute/path/to/private-slot-target-map-output \
  --transport-summary-sha256 <sha256-of-PUBLIC_SUMMARY.json> \
  --output /absolute/path/to/new-private-business-output
```

Only the sanitized `PUBLIC_SUMMARY.json` snapshot is retained here as
`HIA_SLOT_BUSINESS_JOIN_V2.json`. All request, response, machine and diagnostic
captures remain private in the fresh output directory. Build and run only on
Linux x86-64 using the original toolchain; do not use its images as installed
service owners.
