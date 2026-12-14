# Review boundaries

The qualifying evidence consists of the unchanged generated HIA source,
the completed portable VM job 1a274d576b7-10ced-19613, the successful original
Rust build job 1a274d6e7bc-10ced-19640, and the later independent comparison job
1a274dc5a7e-10ced-196fa. All three successful jobs were read back as succeeded,
exit 0, output_complete true, and output_durable true.

The comparison checks 271 typed requests: 104 accepted normalized values and
167 refusals. Eighteen private protocol/capacity controls are excluded from
Rust rejection counts. No native HIA compilation or execution belongs to this
qualification. The actual VM budget remains 50,000,000 steps per invocation,
call depth 128, and zero VM-owned heap; caller-supplied buffers are separate.

The earlier Primary VM run completed the same corpus, but complete archive
export failed during environment loss. Its completion observation is retained
separately; the later AI395 run supplies the complete byte evidence. They are
not counted as different corpus coverage.

Earlier original observer launch/build attempts are review history, not
successful qualification. The root owner retained the original v1
launch_unknown identity without replaying it. The v2 build encountered an
enclosing adapter Cargo.toml because its output was nested beneath that input
directory. The successful v3 changed the output location; its source and
dependency inputs are separately pinned by the retained successful receipts.
Neither an unobserved launch nor a failed build is treated as a success.

This bounded candidate does not claim exact serde error wording/line-column
equivalence, positive 8 MiB input materialization, the theoretical 65*N maximum
arena, an 8,000,000-step execution-budget qualification, source-map semantic
controller integration, public routing, selected compiler certification, or
whole-runtime replacement.

The current config/schema typed lexical source is an unchanged fixed input.
The original tests were copied unchanged into the Rust build; the build receipt
correctly records that those original tests were not run. The new differential
corpus and full VM arena checks are the actual new verification performed.

Source, VM, original observer build, and subsequent differential receipts keep
their separate meanings. The VM receipt is not altered to claim a Rust
comparison performed later. No Git refs are changed by this artifact package.
