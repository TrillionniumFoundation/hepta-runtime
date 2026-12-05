# Process owned hub and slot 110

This profile joins the complete captured Process controller to the installed Runtime configuration. It is a qualified component. Slot 109 and the complete public Process family are not activated by this package.

## Source and compilation authorities

The Runtime source baseline is `f3986ecaa99efcd38c99728113cc3406167ffbb3`. The unchanged native compiler is Hepta `d3e2c90173cf733e42b299d0c4274df4b593a12f`, tree `8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49`. The controller and role bank retain the complete separate F3 source authority documented in `CONTROLLER_ROLE_BANK_ABI.md`. Their 39-source package is a prerequisite, as is the complete Host general SSH package.

All five original SSH policies and the complete original mechanical executor are retained through explicit inverse construction. The new exec-FD entry adds owned executable/pass-FD capture. A separate controller entry uses a separate HIA I/O policy for full controller output. The old SSH and exec-FD entries retain their original 8 MiB stream domain. The new controller policy changes exactly three constants; its complete predecessor source is recovered byte for byte. Dynamic buffer movement is mechanical and checked by the HIA policy.

`scripts/build_public_process_hub.py` feeds the complete object to the unchanged HIA ELF producer. The resulting ELF is the production component; the system linker shared libraries used by the observation tests are only qualification carriers. The author independently compares the entire native producer output and all eight embedded images. It admits only PC32/PLT32 internal relocations.

## Normal construction

Use fresh output directories and fresh native module names. The compiler/build cache must pass the original NativeBuild identity checks. The following names denote explicit directories, not environment discovery:

- R: the Runtime tree containing this package and its declared predecessors.
- D: the exact Hepta compiler checkout above.
- N: an original qualified NativeBuild cache.
- P: a normal complete Host SSH owner build.
- B: a normal controller role bank build from the prerequisite package.

First produce P with the unchanged `authoring/host_inspection/author_ssh_owner.py`. Then run these authors in dependency order:

```text
authoring/process_owner/author_exec_fd_owner.py
  --runtime R --predecessor-runtime R --predecessor-build P --output EXEC_FD

authoring/process_owner/author_controller_capture.py
  --runtime R --hepta D --bootstrap N --predecessor-build EXEC_FD
  --module-name UNIQUE_CAPTURE --output CAPTURE

authoring/process_owner/author_hub_frames.py
  --runtime R --hepta D --output FRAME_SOURCE

authoring/process_owner/author_public_hub.py
  --runtime R --executor-build CAPTURE --output HUB

scripts/build_public_process_hub.py
  --runtime R --hepta D --bootstrap N --hub-build HUB --bank-build B
  --frame-manifest FRAME_MANIFEST --module-name UNIQUE_LINKER --output COMPONENT

authoring/process_owner/author_component_loader.py
  --runtime R --component COMPONENT --output LOADER
```

The frame source author must reproduce the tracked source and composition byte for byte. Compile that complete tracked `native/process_hub_frames.hepta` using `NativeBuild(D, N).compile(UNIQUE_FRAME_NAME, source, standalone=None)`; its returned manifest is FRAME_MANIFEST. No hand-produced image or unchecked compiler cache substitutes for this step.

LOADER's complete `loader.S` binds the exact normal component header, segment extents and export offsets to `scripts/runtime_mcp_process_component.S`. Include that assembly with the unchanged `scripts/runtime_mcp_process_bridge.S` in the final outer graph. Supply `RG_PROCESS_HUB` and `RG_WORK_HIGH` as engine constants. Patch the bridge's single eight-byte `runtime_process_component_image` address table with the whole component image using the normal outer HIA image packer. No slot-total-dependent singleton offset is hardcoded here.

## Explicit administrator and component lifetime

`runtime_process_hub_create(path, path_length, sha, sha_length, environment)` binds the normal administrator controller manifest path and its SHA. Those administrator inputs are not synthesized from configuration tokens. The bridge obtains its fixed component image from the address table.

The production mapper captures the entire fixed internal image into private anonymous memory before interpreting its header. It checks the exact complete 256-byte expected ELF header and the 32-byte initial writable state. The complete internal image body is the source-bound normal graph member, not an arbitrary user ELF. The text range becomes RX; the writable tail remains RW. The component is position independent by the complete relocation check in its normal author. The original executor's writable state is retained, not dropped or placed in an executable-only blob.

The returned outer cell has these offsets:

| Offset | Value |
| --- | --- |
| 0 | HPRCEL01 |
| 8 | Actual owning PID |
| 16 | Private component mapping |
| 24 | Inner hub |
| 32 | Engine binding count |
| 40 | Closing state: 0 open, 1 closing, 2 joined |
| 48 | Cell synchronization word |
| 56 | Mapping extent |
| 72 | Original installed configuration control identity |

`runtime_process_hub_ready` reports actual completion of role-bank receive and reap. The bank supplies thirteen SCM_RIGHTS descriptors with its complete 896-byte response. Parent process locks are not treated as a pre-existing role FD bank. The source-bound loader normally captures the administrator's nineteen-role graph and the embedded controller. All newly received low descriptors are privately promoted; a legitimate borrowed parent FD 2 remains admitted.

`runtime_process_hub_bind(cell, engine)` retains the cell and binds the exact installed configuration control from engine+24. Further binds must match that control. `runtime_process_hub_unbind` refuses every nonzero future, including a terminal result that has not been reset. The engine must call `runtime_process_public_destroy` to reset that terminal future before unbinding; active and quarantined requests remain refused. This prevents a later engine reset from accessing a cell that unbind allowed to be destroyed. `runtime_process_hub_close` continues actual inner shutdown/join; `runtime_process_hub_destroy` requires closing state 2 and zero bindings, then destroys the inner hub and unmaps the component. A cancel acknowledgement does not authorize earlier memory or FD reclamation.

## Slot 110 request and installed authority

The global slot is 110. Its ordinary owned ABI is input pointer in rdi, extent in rsi, rdx=0, engine in r15. A continuation admits only rdx=2 for poll or rdx=3 for drop. Descriptor and continuation locations follow the original 64-byte slot layout.

The request is HPRWQ001 with an 80-byte header:

| Offset | u64 field |
| --- | --- |
| 0 | HPRWQ001 |
| 8 | Version 1 |
| 16 | Canonical argument bytes |
| 24 | Canonical complete Host value bytes |
| 32 | Canonical client capability bytes |
| 40 | Installed state path bytes |
| 48 | Opaque owner token |
| 56 | Opaque legacy token |
| 64 | Fixed method ordinal: 1, process_start, in this profile |
| 72 | Zero |

Payload order is arguments, Host, capabilities, state path. Canonical value inputs belong to the preceding HIA admission/projection graph; the mechanical bridge does not parse or re-encode JSON.

Every owned start resolves both opaque tokens through the complete original `runtime_configuration_borrow_pair`, using the engine's installed control. It never interprets token numbers as Linux descriptors. The resolved descriptors are passed to the inner hub, which captures owned duplicates for the child. The parent descriptors are never closed, unlocked or reassigned by the borrow.

The controller's OWN03 profile separately performs the original noncreating directory walk and binds that directory to both original lock inodes. The two lock tokens alone are insufficient directory authority. Actual state path replacement is refused before a job effect. The original global and lane POSIX record-lock transaction graph is retained; no additional speculative cache lock is introduced.

## Future and result lifetime

The original 4096-byte future includes:

| Offset | Value |
| --- | --- |
| 8 | State 1 pending or 2 terminal |
| 16 | Inner hub |
| 48 / 56 | Original immutable request pointer / extent |
| 224 / 232 | Owned result pointer / capacity |
| 432 | Actual request node, including quarantine ownership |
| 448 | Actual result extent |
| 456 | Original engine |
| 464 | Raw return |
| 480 | Original installed control |
| 488 / 496 | Exact outer cell |

Resume checks the immutable pointer, extent, engine, control, cell and original pending descriptor. The bridge copies the owned request through the inner executor before returning pending. The result remains borrowed until reset. A mismatched resume is rejected without replacing the actual live request.

Pending returns 0xffffffdf and extent 0. Completed drop returns 0xfffffff7 and extent 0. Mechanical failure returns 0xfffffffc and extent 0. A normal result returns raw 32 and the exact HPRBR001 extent:

| Offset | Value |
| --- | --- |
| 0 | HPRBR001 |
| 8 | Kind 0 known JSON Value, or 1 diagnostic text |
| 16 | Payload length |
| 24 | Zero |
| 32 | Complete payload |

The result is not a JSON-RPC envelope. Slot 109 must apply the original SDK result wrapper and preserve the external request id through the existing frontend. The sidecar pump observes the actual future state and node. A quarantined child retains its node and captured descriptors; reset, unbind and destroy refuse premature reclamation. The actual executor phase/join, not only its published done flag, controls release.

## Physical qualification

The source package binds the full reports and normal manifests. These gates have completed:

- All thirteen original SSH lifecycle domains, including 26 original/native applications, 51 requests per implementation and 37 simultaneous children. Every observed HIA invocation was replayed over complete input/work/output bytes.
- All 25 exec-FD controls with the complete original same-job response. Original parent flags, native input/capability capture, EOF and actual child reaping remain covered.
- Sixteen controller stream cases, including 32 MiB+1 stdout, 16 MiB+3 stderr, complete three-pipe data and four concurrent wide streams. The original 8 MiB predecessor controls remain separate.
- All 75 HIA frame controls, with complete buffer and exact growth checks.
- The complete actual hub test executed unchanged through the mapped native component, plus 37 physical image refusals, observed RX/RW mappings and final unmapping.
- Two installed native ELF sessions through the real twenty-member configuration graph and slot 110. The initial complete run totalled 1,824 requests; the later terminal-unbind regression run repeats both complete scenes and adds refusal before terminal reset. They include exact same original Linux Some-job response, five bad token pairs per session, configuration and administrator path capture, state directory replacement refusal, mismatched resume pointer/extent, actual controller-image identity, drop after actual exec and pending EOF. Every actual descendant was reaped and parent flocks were released only after actual close.

The original failed observations remain recorded: test-only alignment, missing canonical sort in a private fixture, overly narrow executable-name observation, and an earlier real same-job status-unavailable response. Their later corrections do not alter the original test domains or rewrite failed reports. A separate actual terminal-unbind counterexample also demonstrated the stale-cell failure in the initial bridge; the corrected bridge refuses unbind until the terminal future has been reset, and the complete installed gate repeats successfully.

## Remaining integration and business domains

This package does not activate 109 or claim the whole public Process family. Remaining work includes the normal public gateway, the original pre-host idempotency validation order, the full arbitrary key domain, automatic native_jobs=None installation, original macOS behavior, and complete start/list/read/cancel/status/wait/request/operation/Shell business comparisons. The qualified installed test reuses the same original Linux Some job and performs no new remote launch. Historical F3/D2 controller identities remain explicitly historical and do not certify a new final Worker release.
