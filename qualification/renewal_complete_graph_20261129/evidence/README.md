# Native source-generated renewal graph qualification

Source [8cd9de4a89c5b35078bc819459028a8527d171a4](https://github.com/TrillionniumFoundation/hepta-runtime/pull/213)
passed the dedicated [run 46299198039](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46299198039),
job 141459974956: frozen formatting, source binding, native build, warnings-denied
Clippy and all ten public synthetic controls. The initial formatting-only
failure at 71bd6cd is retained with no native controls executed.

The eight successful synthetic graphs contain 3,534 evaluated states; a
deliberate state-cap refusal evaluated one additional first state. Thus the
suite performed 3,535 synthetic hidden/head forwards, with zero real checkpoint
loads, gradients, numerical optimizer calls or weight writes. The 694-state
charge fixture preserves the two one-bit-distinct network states that the
older teacher quotient merges. The independent combinatorial fixture has 469
states with counts 1/3/9/27/65/131/233. The wrong-B fixture selects a terminal
action with negative law payoff, proving that this constructor did not replace
the learned action with the analytic oracle.

The native harness reported 0.06 seconds for ten tests. The enclosing already-built
Cargo test process and waited descendants took 0.112851774 seconds wall and
0.113251 CPU seconds. Build 10.60 seconds and lint 4.77 seconds are separate workflow
work, not included in these test timings.

BUILD.json and RESULT.json preserve complete structured metadata from the
finished log. Their original ZIP-member bytes were not independently extracted.
Artifact 15325466718 is 3,050 bytes; the upload log reports ZIP SHA
7571903061172f13b29b20a74c0626fa334f0558c406be87ab7f1e7c4df7894b.
The original log UTF-8 digest and reconstructed metadata digests are in
MANIFEST.json. No new model data, checkpoint or hidden cache is published.

Full Runtime CI 46299198055 is a separate pending gate. This evidence does not
establish actual five-parent numerical parity, floating-environment attestation,
external owner authority, an exact value proof, an MCP route or production
adoption. It establishes the tested pure source-generating constructor.
