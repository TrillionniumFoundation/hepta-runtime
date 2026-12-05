# Global process configuration view

This HIA component validates the entire typed installed configuration snapshot
and exposes its controller state directory before selecting any host. The
ordinary existing-job path in `jobs.rs` performs `load_record`, then binds the
record's host to the configured host, then compares the requested host. Looking
up the requested host to discover the jobs directory would change that order.

The preceding `process_config_projection` remains byte identical. The author
replaces only its entry function, retains the other 43 functions exactly and
checks a complete inverse back to the preceding program. In particular, the
complete validator still traverses unselected hosts and their five optional
`native_jobs` roles. This component does not replace the installed configuration
owner or the controller directory lease.

## Request and response

All integers are little endian unsigned 64 bit words. The request is a 32 byte
header followed by the exact installed owner's operation 16 response.

| Offset | Field |
| --- | --- |
| 0 | ASCII `HPJCGQ01` |
| 8 | Zero; no host-name tail exists |
| 16 | Following response length |
| 24 | Zero |
| 32 | Complete `HRCFGM01` response |

A successful owner response contains the complete `HRCFGI01` operation 3 typed
arena. The original envelope checks, full schema checks, range checks and growth
protocol remain in the path. An owner error response is passed through exactly.
No requested host is inspected by this component.

Successful output is the following header and the complete unchanged arena.

| Offset | Field |
| --- | --- |
| 0 | ASCII `HRCFGM01` |
| 8, 16 | Zero |
| 24 | Total output length minus 32 |
| 32 | ASCII `HPJCGI01` |
| 40 | Version 1 |
| 48 | Arena length |
| 56 | RuntimeConfig physical field-table offset within the arena |
| 64, 72 | State directory byte offset and length within the arena |
| 80, 88 | Host map first node offset and entry count |
| 96..127 | Zero |
| 128 | Complete unchanged arena |

Offsets refer to the arena, not the surrounding response. Consumers must retain
the installed snapshot's custody, generation and lifetime. The returned state
directory is configuration data, never a caller-authorized filesystem path.
Typed values alone do not establish absolute-path or private-directory startup
admission. The actual controller owner must supply those guarantees.

## Reproduction and qualification

`author_process_config_global.py` reads the preceding source and composition,
the complete original ordering fragment and this component's pseudo source. It
uses the project's existing author and all original module budgets. The result
contains 44 functions, 309 blocks and 3,653 operations. Generated composition
flags describe source generation; they do not claim execution.

`build_current_process_component.py` executes the unchanged pinned D2c
`CurrentServiceCompiler` constructor and compile entry. It requires the complete
5,152 file source inventory and the original cold receipt with all 60 physical
phase archives and journals. The original 1 MiB compilation capacities, time
limits and history profile remain unchanged. This entry does not start another
cold chain and does not qualify behavior by compiling an image.

`qualify_process_config_global.py` separately admits the current image, full
build receipt, compiler admission, source and profile. It invokes the unchanged
native JSON parser to create real typed arenas and executes the current image
through the original RX mapping helper. It closes and reads back all native
captures before invoking the Rust observer. That observer retains the complete
original type fragments and original locked dependencies; its three-field
RuntimeConfig fixture is explicitly a typed-value reference, not full startup.

The exercised qualification includes 22 typed semantic cases, 26 boundary
controls, 115 native calls and 22 original Rust comparisons. It covers omitted
state defaults, Unicode, empty and long host keys without host selection,
unaltered optional fields, malformed envelopes, complete unselected-host schema
corruption, growth, atomic error output and exact owner-error propagation.
All 5,152 compiler source files are read before and after execution, including
Git blob identity and the executable bit. Physical POSIX modes are retained and
checked stable; this is not a claim that every file has permission 0644 or 0755.

The component is not registered in the default public graph. Installed-owner
custody, JobRecord directory custody, registry publication, remote transport,
completion audit and whole public-route qualification remain separate gates.
