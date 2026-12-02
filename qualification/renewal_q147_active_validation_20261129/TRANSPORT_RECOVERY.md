# Existing worker transport recovery

Two private-host fetches of the connector-provided download reference ended with
TimeoutError before any successful ZIP read or native invocation. Their failure
receipts remain retained. The numerical worker, actual-model protocol and
five-parent attempt allowance have not changed.

This workflow uses GitHub's official cross-run artifact reader with read-only
Actions permission to retrieve artifact 15318656105 from run 46281675177.
It authenticates the original manifest and the exact 811,120-byte ELF with
SHA256 99bd90dc94664bea8e6720d9b4e50e22987b380dc6b131f53886a15413b28604.
It does not compile or execute that file.

A gzip transport envelope and numbered chunks are emitted into the workflow
log, with per-chunk, full-envelope and original-ELF SHA256 values. Only the
existing public mathematical worker is included; no model, graph, hidden state,
private path or credential enters this workflow. This envelope is not a claim
to have recovered or verified the original outer ZIP bytes.

The receiver must verify every chunk, the complete compressed envelope, the
bounded decompressed length and the original ELF hash before using the already
frozen actual-model entrypoint. Transfer retries cannot create a new model
attempt. A failed or incomplete transfer never starts the solver.
