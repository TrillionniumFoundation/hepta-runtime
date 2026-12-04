# Complete installed Host projection

This successor supplies the entire f398 HostConfig serialization to trusted
Process and Host consumers. The output includes the original nineteen fields,
all protected policy fields and every privileged action, and the optional five
NativeJobEntries pins. Its pure HIA source retains all 49 functions of
process_config_identity.hepta. The author changes only the entry and the byte
emitter, retains exact clones of both, and reconstructs the entire 183330-byte
predecessor. The complete validator and serializer are unchanged.

## Source and compilation

Run authoring/process_owner/author_host_projection.py with --runtime ROOT,
--hepta the original d3e2c90173cf733e42b299d0c4274df4b593a12f compiler checkout,
and --output NEW_DIRECTORY. The emitted files must equal
native/process_host_projection.hepta and its composition. Compile that HIA
source normally with NativeBuild.compile, standalone=None and the existing
batch-plan.v1 byte profile. The qualified B3 remains
bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0.
The public registry allocation is global slot 113.

No original query, configuration source, allocator, schema or budget is changed
by this package. The installed profile uses the previously authored Host20
JSON, validation and identity leaves together. The old nineteen-field physical
arena remains its own historical input domain; its original None JSON values
and byte serialization are preserved by the Host20 schema.

## Two explicit selector domains

The original f54 binary_named_host returns a Host field-table offset. Original
query4/query5 instead return an HRCFHOST record whose opaque at payload+16 is
the Host map-entry node. These are distinct values. A caller preserves the
selected value and chooses its explicit request domain:

| Request magic | Selector kind | Opaque meaning |
|---|---|---|
| HCFHPQ01 | 1 | Original private f54 field-table offset |
| HCFHPQ02 | 2 | Original query4/query5 HRCFHOST map-entry node |

Both requests have a 24-byte header, with little-endian u64 opaque at +8 and
complete arena length at +16. The entire HRCFGA01 RuntimeConfig schema100
arena follows at +24. The physical extent must be exact. After complete
original arena validation, the leaf scans the root hosts map and binds the
selected value to one exact type101, count20 Host entry. It does not guess one
selector domain from the other or treat a caller byte string as an authority.

The production route obtains the original query4 result before selector2.
Private direct callers may use selector1 only with the original f54 result.
Host name matching and its original error order remain in the installed owner.

## Complete response and growth

Success returns raw 64 and an HCFHPR01 header followed by exact original
HostConfig Serialize JSON. The actual output extent is 64 plus the payload
length, even though the raw return is 64.

| Header offset | Value |
|---|---|
| +0 | HCFHPR01 |
| +8 | Status 0 |
| +16 | Complete JSON payload length |
| +24 | Unchanged request opaque |
| +32 | Matched Host map-entry node |
| +40 | Explicit selector kind 1 or 2 |
| +48, +56 | Zero |
| +64 | Complete JSON payload |

NativeJobs Some is serialized first, with all five original roles and both
fields per pin. None is omitted exactly. The remaining nineteen fields retain
the original Rust declaration order; nested maps retain their original order
and every string uses the retained serializer. Unknown raw fields and invalid
typed inputs retain their original upstream domains.

There is no additional 8 MiB cap. The leaf measures exact JSON bytes first.
Required workspace is 32768 plus the full arena size; required output is 64
plus the exact measured JSON size. Insufficient capacity returns the original
growth ABI: raw 0xffffffd0, HGRWS002 header32, kind1 workspace or kind2 output
at +8, exact required bytes at +16, reserved +24 zero. If the output cannot
hold the 32-byte growth frame, raw 0xfffffffe leaves it unchanged. Malformed
requests or an unbound selector return 0xffffffff without publishing output.

## Actual installed borrowing

scripts/runtime_mcp_configuration_typed_borrow.S exports
runtime_configuration_borrow_typed:

- Input rdi is the original configuration control at engine+24.
- rsi and rdx are the two original opaque owner/legacy tokens.
- Success returns rax=0, rdx=ownerFD, rcx=legacyFD, r8=typed arena pointer,
  r9=typed extent, r10=workspace-relative typed offset and r11=workspace.
- Failure returns rax=-22; all result registers are unusable.

Every invocation first calls the unchanged runtime_configuration_borrow_pair.
This checks the installed owner and both tokens against the complete original
descriptor registry. The typed getter then checks the complete dynamically
owned workspace and quantum, installation publication length at workspace+32,
the matching outer request length and HRCFGA01 length, root bounds and schema.
The installed arena begins at 1048576+2*quantum+24. Zero quantum retains the
original 1 MiB default; the whole owner reserve geometry is 8*quantum+1048832.

The getter never opens, duplicates, closes or locks a descriptor, reads a
configuration pathname, constructs a replacement root, or converts a token
directly into a Linux FD. FD 0, 1 and 2 retain the original admitted domain.
The returned bytes remain borrowed from the existing installed owner. A fixed
consumer must preserve that original lifetime and copy or consume the span
under its owned call. The pure slot113 request alone is not a capability.

The full snapshot-borrow assembly is recoverable from the new getter by the
explicit inverse in authoring/process_owner/author_typed_borrow.py. The
configuration publication authority is the unchanged f5 b48 of
host_config_projection_owner.hepta; its region and reserve functions determine
the geometry. No new query was added to that owner.

## Qualification boundaries

process_host_projection_native.py compares the complete outputs against the
unchanged f398 HostConfig observer, keeps the whole old Host corpus and raw
byte frontier, and exercises both selector domains, None/Some, all protected
and action fields, values above 8 MiB, the admitted unused struct words, a
normalized raw-byte state path, and exact buffer/growth controls.

process_configuration_typed_borrow_native.py checks full memory, callee-saved
registers, stack custody, original FD domains, token registry refusal and
quantum relocation. Its synthetic registry domain is named explicitly.

build_host_projection_fixture.py constructs a separate private real-process
fixture from the complete normally compiled original nineteen-image config
graph, adds the normally compiled pure HIA projection as private slot18, and
uses the original native HIA linker. All original boundary text is reversibly
retained. The fixture wire HCFHBQ01 is exactly40 bytes: magic, selector magic,
original opaque, original owner token, original legacy token. A mechanical
join calls the real strict typed getter, copies the complete retained arena
and delivers the standard HCFHPQ01/02 request to HIA. It does not interpret
Host JSON or permission fields.

process_host_projection_actual.py uses actual configuration startup, query4,
query18 token delivery, strict registry borrowing and the HIA projector in the
same native process. The unmodified complete old lease suite remains a separate
gate. These fixtures qualify installed configuration delivery; full public MCP
Process and Host business handlers require their own integration gates.
