# Configured job owner projection

`process_config_projection.hepta` reads the complete original typed configuration
snapshot returned by the installed config owner's operation 16. It preserves the
original 42 validator/schema/helper functions byte for byte, replaces only the
host projection entry, and adds one string-offset projection helper. The full
original source can be recovered by the inverse recorded in the composition.

This component supplies configuration data to a private process continuation.
Its input frame alone does not establish installed config-owner custody. The
public dispatcher must obtain the snapshot from its already admitted owner and
retain that binding. The component does not perform startup validation, select a
controller, admit executable artifacts, read a job registry, or install a route.

## Input and admission

The borrowed input starts with `HPJCFQ01` and three little-endian u64 words:
host-name byte length, config-owner response byte length, and zero. The exact UTF-8
host key follows, then the complete `HRCFGM01` response. A successful response
contains `HRCFGI01`, operation 3, the arena byte length, and the whole original
`HRCFGA01` arena. The original full typed arena validator runs before projection.
No array, map, nested native-job record or unselected host is replaced by a
partial JSON fixture.

Lookup uses the exact configured map key. It does not trim, case-fold or substitute
an SSH target. Missing keys preserve the original host lookup error. Existing job
observation supports both execution modes; this projection does not introduce an
`allow_execute` requirement for observing an existing job. All five role pins are
projected when the optional `native_jobs` record is present. Physical HostConfig
field 20 and its original type descriptors remain unchanged.

## Output

Success is a complete `HRCFGM01` response, followed by this fixed projection and
the byte-exact original arena. Offsets in the table are measured from the start
of the complete response. String spans are offsets into the appended arena.

| Byte offset | Value |
| ---: | --- |
| 0 | `HRCFGM01` |
| 8, 16, 24 | Status 0, zero, response length minus 32 |
| 32, 40 | `HPJCFI01`, version 1 |
| 48 | Execution mode: 0 isolated, 1 operator |
| 56 | Platform: 0 Linux, 1 macOS |
| 64 | Bits 0–4: allow_execute, allow_pty, allow_write, allow_job_network, allow_detached_fallback |
| 72 | Native-job profile present: 0 or 1 |
| 80 | Arena byte length |
| 88, 96 | Selected host and global field-array offsets within the arena |
| 104, 112 | Exact selected host-key offset and length |
| 120 | Zero |
| 128, 136 | Configured state-directory string span |
| 144, 152 | Configured SSH-target string span |
| 160, 168 | Configured remote state-directory string span |
| 176–191 | Zero |
| 192 + 32 × i | Executable offset/length and SHA256-string offset/length for role i |
| 352 | Start of the complete unchanged arena |

Role order is entry, submit, observation, cancel and launcher. Their executable
roles are the original `hia-job-entry`, `hia-job-submit`, `hia-job-observation`,
`hia-job-cancel` and `hia-job-launch`. An absent profile has 160 zero role bytes.
The copied arena retains every original policy field for later native policy
owners; projecting these five pins does not independently validate their files.

An original config-owner error is returned byte for byte. Invalid frames, UTF-8,
reserved words, sizes or complete typed arenas return `0xffffffff`; an output
smaller than 32 bytes returns `0xfffffffe`. Original `HGRWS002` growth handles the
32768-byte workspace and actual response length. No compiler or public buffer
profile is enlarged.

## Construction and independent behavior

The original current compiler constructor built the v9 source after its complete
D2c native cold admission: 1899 bound sources, 60 physical phase archives and
journals, 479882 retained nodes, the original 180-second qualification bound and
3-second cleanup bound. The build itself reused this admitted cold product and
did not start another cold build. The constructor's source, profile, manifest,
native image and full admission report are retained with the component build.

The JSON parser retains its separate d3e `development_fixed_point` identity.
The projection's identity is D2c `original_native_cold_admission`; the retained
production `NativeModule` is unchanged and correctly rejects this current image.
Qualification uses the original byte-exact
`tests/hia_native/host_processes_native.py` RX mapper over a sealed memfd holding
the already admitted image. The original configuration Session retains its
complete guarded buffers and actual growth transitions. This transport is only
for qualification, not a new production component loader.

`qualify_process_config_projection.py` requires the exact current build transfer,
the original compiled Rust reference, the current compiler source tree/profile,
and the original helper. It physically checks all 5152 captured compiler sources
before and after native execution. Its 100 semantic cases cover exact host keys,
both execution modes, independent policy flags, all five pins, defaults and null
profiles, long/Unicode/NUL strings and retained unprojected policies. It completed
434 native calls, 33 boundary controls, nine compiler/admission rejection controls
and 100 original Rust reference calls. Native captures were closed and read back
before the original reference was run. The first old-loader refusal and the
later absent-profile fault-fixture error remain separate failed observations;
the passing version selects a real five-role arena for the full-role corruption
controls without changing the HIA source or original validator.

This result does not qualify public process routes, installed config-owner
custody, controller artifact admission, whole startup, registry ownership, or the
separate 344-case descriptor suite whose original job remains unknown.
