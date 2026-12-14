# Native million-line content-index verification

The unchanged HIA content image materializes all 1,000,000 index rows. One fresh original Rust request computes 2,000,000 offsets: the beginning and end of each one-character line. Every native (start, length) pair matches these actual original-function results. Output is 16,000,064 bytes plus a 37-byte unchanged tail. The final gate makes one native call and zero VM calls.

The archive retains every native input, output, workspace, invocation and child stdout/stderr. It also retains the original 24,777,828-byte Rust request and 14,888,992-byte response losslessly as gzip streams. Native entry time was 88,143,077 ns on the observed host; this is not a portable performance guarantee.

The final oracle is a separate source-reproduced build bound to original sources, 110 locked dependencies and all 23 original tests. Build/test receipts are included. An earlier frozen-reference observation also passed; JOBS.json preserves both original durable identities and confirmed terminal states. Only the final portable gate is counted by the top-level coverage totals.

The image remains 30,189 bytes, SHA-256 899d917a929b5629fe82010cab0ca36d538416fcd5c6dd9a4334c22bac21c088. The shared observer has SHA-256 816058f0d05f81b82ff8fec3c547831efad8789f2f5d7a2601b6c232ed7003f8 and retains 16 MiB input, 32 MiB mutable buffers, a 256 MiB native address limit, 10-second native CPU limit, read-only source, sealed RX image and guard pages. No source-map quota or compiler guard changes.

## Reproduce

Build the original oracle using the sibling oracle package, then run:

```sh
python3 -I -B qualify_million_lines.py \
  --image "$CONTENT_IMAGE" \
  --oracle "$ORACLE_BUILD/frozen/hia-source-map-oracle" \
  --oracle-build-manifest "$ORACLE_BUILD/BUILD.json" \
  --oracle-package ../oracle \
  --oracle-validator ../request/qualify_request.py \
  --probe ../large-materialization/application_probe.py \
  --output /tmp/hia-content-million-lines-reproduction
```

Use a fresh output directory. The pinned shared original-oracle validator checks actual sources, recipe, lock and original tests, allowing independently rebuilt debug ELFs without assuming byte identity across build paths. Expected offsets come from the actual original Rust function.

Public routing, production activation, whole-runtime replacement and old-stack removal remain unqualified. This is bounded pure-data component evidence.
