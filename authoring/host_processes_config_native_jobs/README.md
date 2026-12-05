# Process configuration projection with native job profiles

This component pairs the existing `host_processes` permission projection with
the complete typed configuration schema that includes `HostConfig.native_jobs`.
The original nineteen physical host fields retain their positions; the optional
native job bundle occupies field 20. The preceding projector remains unchanged
and is compiled as a negative admission control.

`author.py` starts from the complete native job identity owner with 49 functions. It
adapts only 19 read-buffer byte/length operations to the existing immutable
snapshot subview. Reversing those operations and removing the view helpers must
recover the complete input program exactly. The source hash, both paired schema
compositions, unchanged installed snapshot owner, original Rust policy, and every
authoring input are captured and rechecked.

The selected host still passes the same original policy in the same order:
installed configuration availability, exact configured host lookup, operator
execution mode, and `allow_execute`. The policy source, read-view source, error
literals, platform mapping, and target extraction are unchanged. The entire
arena is admitted before a host is selected, so corrupt native job records on
another configured host cannot bypass admission.

## Private ABI

No public selector is assigned by this component. Its ABI matches the preceding
projector so a private graph can substitute the paired validator explicitly.

| Frame | Words and payload |
|---|---|
| Installed owner request | `HRCFGQ01`, operation 16, reserved 0 |
| Projector input | `HPCFQ001`, host UTF-8 byte length, complete owner response length, reserved 0; then host bytes and unchanged complete owner response |
| Owner response | `HRCFGM01`, status, reserved 0, payload length; then payload |
| Successful snapshot | Owner status 0 with `HRCFGI01`, operation 3, arena length, complete `HRCFGA01` typed arena |
| Successful projection | Owner status 0 with `HPCFI001`, platform, target byte length, target bytes |
| Upstream owner error | Owner status 1 and its original UTF-8 payload, returned unchanged |

The successful projected response has `HPCFI001` at byte 32, platform at 40,
target length at 48, and target bytes at 56. Its total length is 56 plus target
length. Linux is 0 and macOS is 1. This leaf projects both platform values; the
separate Linux capture transport retains its explicit platform restriction.

The six-argument native entry returns the complete output length. The unchanged
refusal codes are `0xffffffff` for invalid framing or arena, `0xfffffffe` for an
output shorter than 32 bytes, and `0xffffffd0` for an `HGRWS002` growth record.
Growth kind 1 requests at least 32768 workspace bytes, kind 2 requests output
capacity, and kind 3 denotes an unrepresentable resource extent. Input bytes are
borrowed and remain unchanged.

## Qualification and integration boundary

`build.py` uses the unchanged current compiler adapter and cold authority. It
compiles four native modules: this projector, the paired typed JSON producer,
the paired identity owner, and the preceding projector. It checks every copied
source and manifest against captured bytes and rechecks all compiler inputs.
Captured Python author/build modules execute directly from those captured source
bytes; timestamp-valid bytecode caches cannot substitute other code.

`tests/hia_native/host_processes_config_native_jobs.py` retains all 68 preceding
original Rust policy comparisons, 27 capacity controls, 17 malformed frames, and 26
original arena corruption controls. Additional cases cover absent/null/present
native job bundles, permission combinations, and a bundle on an unselected host.
Actual native compact serialization must retain every configured role and digest.
All five nested roles receive pointer, size, type, count, and UTF-8 corruption
controls; both the paired identity owner and this projector must refuse them.
The unchanged preceding projector must refuse the new 20-field host arenas.

Actual qualification passed on ROG using D6056, the unchanged admitted cold
receipt, and the exact current compiler adapter. In addition to all preceding
controls, 28 paired policy results matched original Rust and 59 new arena
corruptions were refused by both complete admission paths. The final native
projector image is 177170 bytes with SHA256
`5a2295627a3252bef811b44aa7cd53151a96f6f409505fb707f3d0de058e6bdb`.
Its authored HIA source is 182601 bytes with SHA256
`e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f`.

`qualification/READBACK.json` binds all 24 exported source, manifest, original
comparison, and durable job records. The complete readback archive is retained
alongside the individual records. The first qualification's incorrect mutation
offsets remain recorded: it selected a struct value slot instead of the actual
string length slot. The corrected qualification changed only those test offsets;
all four product/control images remained unchanged.

These are component tests over snapshots from the real native typed producer.
They do not replace installed configuration lifecycle admission or original
startup semantic validation. The new parser, identity, validation, installed
owner binding, and all snapshot consumers must be integrated together before
public activation. The projector never drops an unrepresented `native_jobs`
field and never uses a Python or Rust policy fallback at runtime.
