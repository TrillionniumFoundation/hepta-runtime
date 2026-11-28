# JobRecord native reader and emitted descriptor bridge

This directory preserves the completed component executions under the exact
source bytes committed with this evidence. It is not a qualification of the
nine public process interfaces.

## Executed results

| Scope | Methods | Native reader calls | Result |
| --- | ---: | ---: | --- |
| HIA reader + HIA JobRecord parser + explicit QA Python syscalls | 21 | 207 | PASS, 6.901966374833137 s |
| HIA reader + HIA JobRecord parser + HIA-emitted private descriptor bridge | 21 | 207 | PASS, 8.026370284846053 s |

The second scope additionally passed 27 emitter refusal controls. It used
the actual emitted 1,905-byte bridge, with initial/terminal sealed RX bytes
equal. The source assembly construction is preserved as an independent
reference and does not imply that an assembler is required after installation.

The actual limits remain 4 MiB raw JobRecord JSON, 65,536-byte read chunks
and the exact typed schema. The complete cases cover pending, launched and
launch_unknown; output growth without repeating effects; defaults and unknown
fields; malformed, duplicate, missing and mismatched records; exact/over-limit
input; long IDs and malformed request headers. Every owned read path closed
its descriptor once.

## Complete originals

originals.tar.gz contains all five original preparation and execution roots:
357 regular files, 49 directories and 577,405,575 uncompressed file bytes.
index.json records every member byte hash and mode. Desktop verified the
complete archive and every original member; Mac independently verified the
same complete archive. readback.json and remote-report.json are unchanged
original reports. The actual two functional result files are also copied
verbatim to this directory for review.

author-preparations.tar.gz separately retains the first failed author source
and stderr, the successful full reader author output, and the full descriptor
emitter author output. The earlier failure has not been converted into PASS.

Run python3 -I -B readback.py from any working directory to verify the
fixed whole archive, fixed index, every archived byte and mode, and the
nine current production source files. This is a data readback only and
does not rerun a native product.

The committed composition JSON documents source generation and therefore
keeps its original native_execution/native_compiled flags false. Executed
results are in the separate original result files and qualification.json;
no generation metadata has been relabelled.

## Remaining integration

The HIA request parser, validation, identity, typed JobRecord parser,
original JobReceipt publisher and this reader are independent components.
Pending/dispatch/outcome transitions, installed op10/op11 five-role
admission, real SSH job framing and the public router remain open.
File op12/HFBSHP03 does not authorize these job roles. Shared global slots,
original Rust implementation and original test bodies are unchanged.

All qualifications here retain DEVELOPMENT scope and
public_process_qualified=false. Runtime's fixed d3e2/bfd compiler remains an
explicit dependency distinct from the Hepta acb cold compiler.

The first delivery readback observer rejected the archive's embedded index.json.
The retained original tar contains that fixed 95,280-byte index as its 407th
member, in addition to the 406 indexed source/execution objects. The revised
reader requires its exact external-index bytes and 0400 archive mode. The
initial observer source and nonzero result remain in data-readback-observer-failure-v1;
no native product or original control was rerun for this correction.
