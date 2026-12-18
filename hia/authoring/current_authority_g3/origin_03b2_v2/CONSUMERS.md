# Explicit new-origin authority consumers

These two orchestration sources select the separately published 03b2 requalification origin
`/home/qq/hia-root-a205-cold/requalified-origin-03b2-a205-v2` and the new, separately named
`native/public_hia_service_compiler_03b2_requalified_origin_v2.json`.
The prior profile, driver versions and historical native outcomes remain unchanged.

The Runtime commit/tree and independent qualification-author commit are explicit arguments.
The clone seed is the complete, independently verified v11 checkout; it does not grant
qualification to the selected Runtime. The actual Git commit/tree is checked before and
after each run. The output directory is atomically claimed before any subprocess.

The serial driver preserves every complete function AST. The packing driver additionally
uses the same captured-source execution used by serial: the complete qualifier is compared
to its Git blob and fixed SHA, retained, and executed from those exact bytes. The new packing
readback path binds the complete driver, captured qualifier, literal child program, selected
source tuples and output. The historical pathname execution reader remains explicit.

All original child limits remain: serial and kernel bodies 60 seconds; native compiler
owners wall 20 / CPU 10 / cleanup 3 seconds; original outer qualifier allowance 4,800 seconds.
No native code or Rust reference was executed by this source checkpoint.

The combined 36 source/process controls passed without skips, expected failures or unexpected
successes. Initial R1 ran all 36 but had three missing-fixture errors because the reconstructed
local source view lacked the unchanged qualify_images.py dependency. R2 passed after restoring
that exact source. R3 passed again after binding the new verified clone seed. All transcripts
are retained; these controls do not replace fresh actual serial or packing execution.

DRIVER_RELATIONS.json and READBACK_SOURCE_RELATION.json preserve whole prior source inverses.
The unchanged original run_authority.py still implements the real native gates.
