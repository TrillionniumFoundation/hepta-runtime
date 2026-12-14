# Native source-map full-row materialization

This supplement closes the diagnostic output-buffer gap for the already frozen HIA mappings image. Six fresh guarded native calls materialize every row from the original Rust trace records 204, 205 and 213: 199,999, 200,000 and 4,096 rows in both declaration and stable-sorted order. All output bytes, including exact-capacity boundaries and untouched tails, match the published original Rust results. The 200,000-row sorted call took 2,388,514,866 ns in this observation; this is an observation, not a portable throughput guarantee.

## Scope and reference

The reference is the complete original Rust JSONL trace already committed at `199cd498309fceed40f11e4ea2844e5e32463a8a`, sibling `mappings/qualification-rebuilt-v1/original-rust.jsonl.gz` (94,956 bytes; SHA-256 `ff575a781762ae140434ddf4554054f1e5f3e38f45665f28a92428a7266b2f3b`). This run performs **zero new Rust calls** and replays the unmodified recorded full rows. It does not reconstruct the earlier qualification run.

The unchanged native image is sibling `mappings/native-v1/source-map-mappings.image.bin` (69,733 bytes; SHA-256 `d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604`). No HIA implementation, compiler, language guard, mapping quota, or original test is changed.

## Guarded observation

The separate component diagnostic observer accepts at most 16 MiB of input and 32 MiB each of output and workspace, permitting the actual 9,600,032-byte mapping output. It retains the original read-only input, sealed read/execute image, guard pages, 256 MiB address-space limit, 8 MiB stack limit, zero core dumps and 10-second CPU limit. It explicitly grants no compiler or production-loader qualification. The observer is the byte-identical one used by the separately qualified regular JSON admission component.

The archive retains each input, expected output, actual output, complete workspace, request and original child stdout/stderr. `RESULT.json` binds their hashes and the reference records. `ATTEMPTS.json` records the pre-execution transfer-newline refusal before the successful run.

## Reproduce

From this directory, with the sibling mappings package present:

```sh
python3 -I -B qualify_materialization.py --package ../mappings --probe application_probe.py --output /tmp/hia-mappings-materialization-reproduction
```

Use a new output directory. The script verifies every frozen input before execution and again at completion. The 808,190 materialized rows are a sum across six calls, not distinct source-map declarations.

Public routing, production qualification, whole-runtime replacement and removal of the old implementation remain unqualified. This is bounded pure-data component evidence.
