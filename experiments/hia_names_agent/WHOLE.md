# Inspect a loop before editing it

[whole_server.py](whole_server.py) adds `hia_whole_module` to the
existing 13 tools. The caller selects this mode explicitly. It can
return a whole source for review even if `hia_edit_context` has refused
to construct a bounded view.

Use [the swap checker setup](COMMUTE.md) with `AUTHOR` pointing to a
matching Hepta [author tools](https://github.com/TrillionniumFoundation/Hepta/tree/ab7553bb502b5fc36bf969ed2293ce53c7868146/experiments/hia_author_agent) containing
`whole_context.py` and `whole-example.*`. Keep the frozen 586d7e1
Python package. No extra executable is required.

```bash
set -euo pipefail
python3 -IB whole_example.py "${args[@]}" --transport json
python3 -IB whole_example.py "${args[@]}" --transport mcp
printf '%s\n' '{"tool":"hia_whole_module","arguments":{}}' |
    python3 -IB whole_server.py "${args[@]}" --transport json
python3 -IB whole_server.py "${args[@]}" --transport mcp
```

The last command is the MCP stdio launcher. The example and checks
use `mcp==1.29.0`.

1. Call `hia_whole_module` with `{}` and follow `result.whole`. For
   your own source reuse the inspection arguments of `hia_edit_context`.
   They contain `source`, `source_sha256` and `sites`.
2. Review the complete source, selected operations and `cfg_cycle`
   paths. The loop example goes from `body` through `test` and back.
   A static path can be infeasible at runtime.
3. Fill out `result.template.edits`. In the example reverse the first
   `changes.args` list. Keep both digests, the order, selectors and
   field sets. Add the same original `source` and send that template
   back to `hia_whole_module`. The server rebuilds the view and
   verifies a fresh whole-module patch and exact source inverse.
4. A preview can change behavior. For an exact commutative exchange
   call `hia_check_swaps` with the original source and digest, the
   listed `selection` objects as `sites`, and the revised source and
   digest as `candidate` and `candidate_sha256`.

The [example client](whole_example.py) completes all four steps. The
server never executes submitted programs or writes the selected text.

```bash
python3 -IB whole_trial.py "${args[@]}" | cmp - whole-result.json
```

The [receipt](whole-result.json) records 88 calls in two fresh JSON
Lines and two fresh MCP sessions. Each client reproduces the bounded
loop refusal, performs the whole-module edit, independently checks the
exchange and compares both scopes on an acyclic batch. A query digest
from the wrong scope is refused. All four transcript digests agree.
