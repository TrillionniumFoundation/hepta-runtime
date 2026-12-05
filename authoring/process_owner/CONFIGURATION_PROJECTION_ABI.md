# Complete installed configuration and hosts-map projection

This successor provides independently selected complete RuntimeConfig and hosts-map
projections. Process observation methods use the hosts-map projection, reading a durable JobRecord before
choosing its configured Host. The original status/wait order is: load the record,
resolve record.host, check the target/state/mode binding, then compare params.host.
Choosing params.host before the record would change the original errors.
The state path remains the original query6 raw-byte path. Serializing unrelated
PathBuf fields first could add an encoding error for an originally admitted
non-UTF8 state path; the hosts-only selector preserves that domain.

## Pure HIA input and output

HCFCPQ01 is a new 24-byte request header. Its words are the magic, an exact zero
opaque selector, and the complete following HRCFGA01 arena length. The arena is
the already installed RuntimeConfig schema 100 value, including all Host20
NativeJobEntries fields and every other configured family.

Success is raw return 64 with HCFHPR01. The complete output extent is 64 plus
the payload length at offset 16. Status at 8 is zero. Offset 24 is zero,
offset 32 is the actual root node offset, offset 40 is selector kind 3, and
offsets 48 and 56 are zero. Root offsets are values from the validated arena,
not a newly imposed alignment rule.

The payload is the complete original RuntimeConfig Serialize JSON, preserving
declaration order, map ordering, optional-field omission, defaults, and all
existing number and string rules. A consumer needing a canonical known Value
can use the separately qualified slot 114 compact operation. This output does
not originate from a raw JSON reparse.

HCFMPQ01 has the same 24-byte request framing and selects the complete hosts map
at root field-table offset + 2*64 (schema type 300). Its response is HCFHPR01
with selector kind 4, selected map-node offset at 32, and the complete original
BTreeMap<String, HostConfig> Serialize payload. It serializes no unrelated
configuration field. The pure gate retains the predecessor\'s admitted byte-valued
non-UTF8 PathBuf while comparing every byte of the unchanged hosts-map output.

Both existing HCFHPQ01 and HCFHPQ02 Host selectors are delegated to the retained
whole original entry function. Their complete input, output, failure and growth
domains remain unchanged. The original full arena validator and serializer
functions are byte-exact, and the author reconstructs the entire predecessor.

## Installed callable

The new HCFCBQ01 request has exactly 40 bytes:

| Offset | Value |
| --- | --- |
| 0 | HCFCBQ01 |
| 8 | HCFCPQ01 |
| 16 | Zero |
| 24 | Original opaque owner token |
| 32 | Original opaque legacy token |

The mechanical bridge obtains the original installed control at engine +24 and
calls the unchanged strict-pair typed getter on every invocation. It copies the
complete captured typed arena, then calls the pure HIA image. It does not infer
an FD from a token, open a replacement configuration, retain a borrowed pointer,
or take ownership of the parent's descriptors.

The hosts-map envelope is HCFMBQ01 with selector HCFMPQ01 and the same zero
opaque value and original tokens. Configuration/map envelopes cannot be mixed.

The original HCFHBQ01 domain remains intact. Mixing either old selector with the
new envelope, or the new selector with the old envelope, refuses before the
borrow. The exports and single 8-byte image address table keep their existing
names: runtime_process_host_projection_entry and
runtime_process_host_projection_image. Slot 113 still returns raw 64 with the
payload length at offset 16. No global slot is added.

HGRWS002 retains the original raw grow code and exact workspace/output required
sizes. The bridge accounts for the aligned copied request and the complete leaf
workspace. There is no new payload cap.

The production query17 token source is exact HRCFGQ01 [17,0]. Its complete
successful response is 80 + raw_config_bytes: outer HRCFGM01, then HRCFLT01
[generation 1, raw length, owner token, legacy token, zero] and the captured raw
bytes. The owner and legacy tokens are at complete-result offsets 56 and 64.
They are nonzero and distinct, including the actual 2/3 token pair; they are not
Linux FD values. A caller must accept the complete query result and its original
growth behavior, rather than truncate it to the token header.

## Reproduction and actual scope

Run authoring/process_owner/author_configuration_projection.py with runtime,
hepta and a fresh output directory. Normally compile the emitted HIA source with
the fixed d3e2 compiler and the existing batch-plan.v1 NativeBuild profile.
build_configuration_projection_fixture.py binds that actual manifest and the
new bridge to the complete prior installed 20-member fixture, reconstructs its
entire predecessor, and uses the original HIA ELF linker.

process_configuration_projection_native.py compares the complete Rust f398
RuntimeConfig and complete hosts-map serialization. process_configuration_projection_borrow.py retains
the whole original mechanical and installed Host test bodies, then adds the
explicit configuration and hosts-map domains. Its complete inverse proof records every
adaptation. The installed fixture obtains its original opaque pair through the
retained op18 projection; query17 routing in a new public Process gateway is a
separate integration obligation.

Qualification includes full Some/None and macOS/Linux values, over 51 MiB
complete configuration results and over 18 MiB complete hosts-map results,
actual registry token mismatches, configuration
file mutation, state directory replacement, descriptor identity, contending
installation, EOF, and both parent locks. It also replays the complete original
Host selector corpus. This component does not declare status/wait or the whole
Process family complete, and does not activate an outer frontend route.
