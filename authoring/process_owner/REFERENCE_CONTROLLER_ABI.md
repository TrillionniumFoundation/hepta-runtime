# Record-first Process controller

This is the native local-record stage required by the original f398
process_status and process_wait order. It does not yet activate either
public method. The complete prior checked controller and public recovery
mode remain separate, fully reconstructable source domains.

## Ordinary construction

Run scripts/build_process_reference_controller.py with --runtime,
--hepta (the original d3e2c901 compiler), --bridge-source (exact F3
0a352be3d9c6), --bootstrap (four normally built F3 native root images),
--native-build, and --output. The driver inherits the complete ordinary
controller builder, compiles all 21 members plus its HIA packer, and
independently compares the complete output ELF. It does not install a
Python or Rust implementation in the resulting executable.

The original 19 roles retain their order. New reference is role index 19
and record is index 20 in the pack; the state-machine dispatch for the
reference owner is module 14. Record uses the unchanged strict D3
batch-plan.v1 image profile; original F3 owners use the original four
native roots. Original 1 MiB member and 8 MiB packed-product budgets remain.

## Whole controller input

The original HIAMBI01 sealed 12-role table and HIAOWN01/02/03 formats
remain. The new domain uses OWN03 and the original parent-owned lock
pair and sealed 8 MiB replay cache. It walks the installed state path,
checks both lock inodes and the original cache admission, and never
closes or unlocks a parent's descriptors.

The seven HPRJB001 segments retain their original framing. Mode 3 at
header offset 64 selects this local stage. Its profile segment is:

- HPRLQ001 (8 bytes)
- decoded job-id UTF-8 byte length (u64)
- the complete decoded job-id bytes

The state-root and catalog segments keep their original meanings.
The stage performs no remote command and allocates no new job identity.

## Reader and errors

The complete original load_record path is preserved: valid_name first;
jobs directory creation; lstat; no-follow/nonblocking open; regular
file, uid, single-link, inode and exact ten-field stamp checks; complete
read with the original 4 MiB limit; second fd/path stamps; direct raw
JobRecord deserialization; record id equality. It does not introduce a
0600-only rule, a fixed 64-hex request_digest rule, or a Value reparse.

The parser is an independent native leaf preserving all complete old
configuration inputs and buffers. Its HPRCRQ01 header is 40 bytes:
operation 1 (original complete Serialize) or 2 (HRCFGA01 typed arena),
type 120, zero default length, and raw JSON length. The original owned
record macro, defaults, sequence form, unknown-field handling and
complete u128 values are retained.

HGRWS002 remains the original growth contract. The controller requests
at least the required workspace and ordinarily twice the prior capacity.
This prevents restarting the full parse after each small arena extension.
No extra semantic width cap is added.

## Local output

The controller returns complete HPRBR001 bytes. Header size is 32:

- kind at 8: 1 for the complete original top-level error, 2 for a captured record
- payload length at 16
- reserved zero at 24

Kind 2 contains HPRRF001 with a 64-byte header: raw-record length at 8,
decoded record.host length at 16, and all remaining words zero.
Complete captured raw bytes follow, then complete decoded host bytes.
This is an internal result and is not an SDK CallToolResult.

The later gateway must copy the entire first response into its own
workspace, return the 110 borrowed node and reset the terminal future,
then select record.host from the same installed configuration and start
the second observation. It must not reread a replaced record file.

## Qualification and remaining integration

The same normally produced final executable passed all original 37
public recovery cases against the complete f398 Runtime, with explicit
SSH byte fixtures and no remote execution. The new real-filesystem gate
passed 472 cases including all 435 original raw records, 4 MiB ± 1,
a 1.2 MiB decoded host, 120000 empty arguments, mode/symlink/hardlink/FIFO,
complete parent-pair/cache refusal controls, and 4096 original Rust
kernel-error displays. Raw-schema qualification separately preserves
9603 complete configuration inputs and 36 whole-buffer combinations.

The earlier wide-array timeout and its exact evidence remain recorded.
The 30-second per-case limit was not changed. Full public status/wait,
observation transport and completion audit still need their successor
integration; this package does not claim those methods complete.
