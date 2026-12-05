# Process read and status reference binding

This HIA component is for the existing `process_read` and `process_status`
contracts. It is not registered in the public engine yet. The similarly
named Hepta `hia_job_status_v1` API requires a different identity and argument
schema; it cannot replace either Runtime tool. The existing Hepta
`hia-job-observation` executable is the reusable remote observation owner.

## Private call sequence

The gateway must run these stages in order. None of these plans grants a
connector permission or authorizes a launch:

1. Decode public arguments with `public_process_params_v1` (kind 1 or 2).
   Invoke the binding with only that successful projection. It validates the
   job ID and returns the exact filename including `.json`. Join it under the
   trusted controller's job registry, not a path from the request. Read it
   with the existing record I/O owner; render read errors and validate the
   whole object and filename identity with the existing record decoder.
2. Invoke the binding with the same params and successful record projection.
   Pass the returned **stored** host and the current configuration owner's
   private operation-16 result to `public_process_observation_profile_v1`.
   Do not look up the caller-supplied host in its place.
3. Invoke the binding with both projections and the result of that lookup.
   It checks the SSH target, remote job directory, execution mode, and only
   then the requested vs. stored host. The remote state path uses the original
   trailing-slash rules. Return a refusal without transport on any failure.
4. An admitted native route gets the exact `HIAJOBQ1` body. Status is a single
   snapshot with flags 63 and the original 10-second transport limit. Read
   retains both unsigned byte offsets and the 15-second limit. Preserve the
   installed artifact pins, absolute deadline, transport/cancellation owner
   and status projection in the gateway. A legacy route tag does not dispatch
   legacy code or permit fallback from a refused native profile. Keep the
   original caller limit separately for the legacy system jobctl wire.

The request is `PJBOQ001`, then three little-endian u64 lengths (params,
record, profile), then those byte spans. The private profile capsule is
`PJBOP001` followed by seven u64s: execution mode (0 isolated, 1 operator),
native profile present, observation pooling selected, stored host byte
length, target byte length, state path byte length, found. Its trailing bytes
are the stored host, configured target, and configured remote state path.
An absent host retains its name with found=0 and no target, path, mode, or
native profile. This capsule is from the trusted configuration owner only;
it is not a public input and does not claim artifact admission.

The response has a 64-byte header: `PJBOR001`, status, plan, body extent,
diagnostic number, deadline seconds, and two reserved zero words. A success
plan is 1 (filename), 2 (stored host), 3 (native observation frame), 4 (system
jobctl), or 5 (other legacy observation). Failure status 1 carries the
original diagnostic text. Capacity status 2 carries the required body bytes
and no body; the minimum workspace is 192 bytes. Malformed private frames
return `0xffffffff`.

The configuration projection consumes `HPCFQ001`, u64 stored-name length,
u64 snapshot length, u64 observation-pool selection, stored-name bytes, and
the exact private operation-16 response. It returns the `PJBOP001` capsule
directly on success, or forwards the original `HRCFGM01` error frame without
altering its diagnostic. It imports the complete native_jobs-aware arena
validator, so individual field spans are not trusted before arena admission.
Observation does not require `allow_execute` or operator mode. The native
profile presence flag is not a substitute for admitted artifact pins. The
input arena must come from the same installed configuration owner, rather
than a client-provided snapshot or a fresh config reload.

## Reproduction

Run `author_observation_binding.py --runtime RUNTIME --hepta HEPTA --output OUT`
against the pinned Runtime PR #389 reference and Hepta F863. Compare both
generated files under `OUT` with their checked-in versions in `staged/`.
The staged sources are authoring inputs, not members of the installed native
source contract. Move them into the production source domain only alongside
registration and a new complete materialization. The author pins
the complete reference files and inversely checks the imported HIA functions.
Build the generated binding, original typed params and original record
projection with the complete F863 cold admission, then run
`tests/hia_native/public_process_observation/qualify_binding.py` with that
construction receipt and the pinned F863 qualification-only carrier shared
with process-list. Generate the configuration projection with
`author_observation_profile.py`, build it alongside the unchanged
`config_json_span_native_jobs` HIA parser, and run `qualify_profile.py`.
The latter compares complete profile bytes from actual native parser
arenas; it does not perform an installed configuration-owner startup.
The production loader is unchanged.

This leaf does not qualify config startup, record open/read failures,
remote snapshot projection, completion audit, or public activation. The
existing remote owner has separate original read/status scripts; passing
those component tests does not establish that either native public route is
installed or that legacy readers can be removed.
