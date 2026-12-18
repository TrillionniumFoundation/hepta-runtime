# Current compiler ownership in the four public component builders

The observation, compact-dispatch, process-wait and host-process helper builders
now accept the explicitly selected current cold-B3 / recursive-G3 compiler owner.
They read its complete custody descriptor and the admitted member's original
producer receipt. A projected public member does not acquire a fabricated local
`build.json`, and a current compiler is never represented by a single historical
image hash.

Each caller first checks the actual `CurrentPublicCompiler` type and v2 selection,
rechecks the owner, reads the custody helper from that owner's Runtime tree, and
matches those raw bytes against the complete source binding. It then compiles and
executes that captured byte string in a fresh module. It checks the helper's own
source read and a physical readback against the captured bytes and rechecks the
owner again. Python import caches and `.pyc` files are not the execution source
for this helper. `SOURCE_BYTES` alone is only a readback check; the caller's
captured-source execution establishes the execution relationship.

The three process builders keep the complete original 50-component graph,
47 fresh private image compilations and 57-entry process ABI. Their original
source/image/profile/standalone checks, physical input readbacks and complete
construction-record comparisons remain. The host helper keeps the original
assembler, linker, ELF permissions, relocation, dependency and bundle checks.
The legacy v1 compiler fields retain their previous shape. None of these changes
switches the default runtime or grants public-route or whole-runtime qualification.

`hia/authoring/current_component_custody/SOURCE_INVERSE.json` contains explicit
forward and inverse replacements for all four complete original sources, which
are retained beside it. Applying the inverse to each complete current file must
restore its complete original byte string. The integration source author must
regenerate the full Runtime map and binding before these builders can be used by
an actual current owner.

Run the source gate from any directory with:

```text
python -B hia/authoring/current_component_custody/run_source_controls.py
```

The gate runs the six named suites, rejects skips and expected/unexpected-failure
substitutions, retains the complete unittest log, checks every complete inverse,
and verifies its captured source inputs again. Its fixtures explicitly synthesize
producer bytes and ELF subprocess observations. It performs zero HIA compiler,
assembler, target, installed-runtime or native behavior qualification calls.
The complete native build and original behavioral gates remain separate work.
