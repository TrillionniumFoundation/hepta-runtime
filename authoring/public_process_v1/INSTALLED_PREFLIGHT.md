# Installed configuration and observation preflight

The request-owned carrier advances the existing HIA observation preflight against
one configuration installed by ordinary controller startup. HIA selects the
registry directory and record, performs parameter and record validation, and
projects the matching host. The C boundary owns buffers, invokes fixed native
children, and supplies the raw Linux directory and record-I/O effects.

## Installed capability

`hia_config_query` receives the internal installed-owner capability. The
dispatcher retains that owner and its serialization domain until every
borrowing request is retired. Only the original immutable `HRCFGQ01`
operations 6 and 16 reach this callback. Their complete response remains
borrowed until the next query or owner retirement; the carrier copies it during
the same invocation before yielding.

The current shared configuration descriptor is control+1024/+1032, as documented
in `native/config_span_abi.md`. A consuming dispatcher must borrow that instance,
including its retained state-directory leases. A request has no installation,
reload, arbitrary owner pointer, configuration path, or replacement-snapshot
parameter. The private qualification query process exercises the same installed
owner through a fixed pipe protocol; it is not a production IPC dependency.

## Request lifetime

`runtime_observation_preflight_start` copies the complete `PJOGQ001`
request before returning. It executes no child. Each `poll` invokes at most one
child and returns `0xffffffdf` while retaining the continuation. Independent
requests can borrow the same installed configuration.

Completed child bytes and their exact input, sequence, and selector remain owned
through parent workspace/output growth. A delivery-only retry must match that
completed call; it copies the retained result without querying configuration,
opening a record, or repeating a filesystem effect. The record child keeps the
existing 4 MiB record limit. Configuration spans remain dynamically growable.

The final `PJOGR001` header and body remain owned through delivery.
`result` returns `0xfffffffe` for a short destination without writing a
prefix; a later adequate destination receives the identical result. Repeated
`poll` and `result` calls do not rerun a child.

Actual handler-future destruction calls `drop`. It suppresses subsequent
children only for that request. An MCP cancellation notification alone does not
destroy this continuation. Every directory and record child closes its transient
descriptors before `poll` yields. `reset` and `free` require a completed or
dropped request; active requests are refused. API calls are serialized with an
atomic entry guard. The dispatcher must also ensure no caller can use the
request after `free`.

## Reproduction

Use CPython 3.14.4, the service compiler checkout admitted by
`native/public_hia_service_compiler.json`, and its complete cold receipt.
Choose fresh output directories and an available temporary directory.

```sh
python3 -B tests/hia_native/public_process_observation/build_observation_preflight.py \
  --runtime "$RUNTIME" --hepta "$SERVICE_COMPILER" --cold "$SERVICE_COLD" \
  --output "$PREFLIGHT_BUILD"

python3 -B tests/hia_native/public_process_observation/qualify_installed_preflight.py \
  --runtime "$RUNTIME" --build "$PREFLIGHT_BUILD" --output "$PREFLIGHT_QUALIFICATION"
```

The builder selects the current 17-member public configuration graph from
`scripts/public_nine_build.py`, compiles it and the observation children
through the admitted native compiler, and uses the actual HIA static linker for
the private installed-configuration executable. It records an exact inverse
proof for every private transport change to the full production startup,
lease, filesystem, JSON, validation, identity, regex, and shutdown adapter.

The retained qualification passed 28 fresh native images, three physical
installed-configuration processes, 52 lifetime/error controls, eight unchanged
original binding-plan comparisons, 74 original binding/parameter comparisons,
and six private frame controls. The oracle retains the production Cargo.lock
versions/checksums and configured dependency features, including
`serde_json` `float_roundtrip` and `raw_value`.

The physical checks include canonical state-path installation, both original
controller locks held until shutdown, replacement of the configuration file and
state symlink after installation, a configuration arena wider than 4 MiB,
completed-record retention after pathname replacement, interleaved futures,
drop before each of 23 child boundaries, absent configuration, original error
precedence, and whole-buffer output-capacity refusal. The accompanying compact
qualification record binds complete construction and result files by hash.

This component does not register `process_read` or `process_status`.
Transport, original absolute deadlines, final record/lifecycle completion,
audit publication, and the final public pump remain separate integration gates.
The original default direct branch and explicitly requested pool branch must
retain their distinct routing and failure behavior.
