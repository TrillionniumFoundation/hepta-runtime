# Submit an agent's own order to the direct HIA backend

Use the [Hepta scheduling experiment](https://github.com/TrillionniumFoundation/Hepta/tree/18068db1e91f44a6599ed0ed7d6df29fead72660/examples/hia_selfhost_capacity/live)
with its pinned FRAMES compiler. This second local entry point preserves the two original
[machine tools](README.md) as a separate service. It offers two new tools on JSON lines or
the MCP Python SDK 1.29.0. No network listener, user-supplied file path, object loading,
installation or deployment is part of either tool.

## Reproduce

Use Python 3.12 on Linux x86-64. Set ROOT to the Hepta checkout above, F to the FRAMES
compiler with SHA-256 `358139bfd33e803577c05c7913ccf1304984b3a7901862955a35ba9caecc29db`.
Install dependencies as in [the original service](README.md). Start in this directory.

```bash
set -euo pipefail
args=(--hepta "$ROOT" --compiler "$F")
python3 -IB schedule_example.py "${args[@]}" --transport json
python3 -IB schedule_example.py "${args[@]}" --transport mcp
python3 -IB schedule_trial.py "${args[@]}" | cmp - schedule-trial.json
```

To connect an agent, configure the stdio command as `python3 -IB /absolute/path/to/schedule_server.py --hepta ROOT --compiler F --transport mcp`.
Use absolute paths and replace ROOT and F with their local values. For a JSON client,
start the same command with `--transport json` and send this line.

```json
{"tool":"hia_schedule_options","arguments":{}}
```

## Workflow

1. Start with `hia_schedule_options({})`. The response contains a complete HIA example.
   Submit its `example` object to the same tool. It returns a graph even if no proposed
   object can run within the stack constraint.
2. In the flattened pure block, graph node i has the form [opcode, left, right].
   Parameter k has ID −1−k. A node's ID is its index, including operations which never
   reach the result. Respond with the original fields plus `order`, a permutation of all
   nonnegative IDs respecting operand availability. The client may explore many legal
   orderings. The example uses a deterministic left-first postorder traversal.
3. Inspect the old order, dead-operation elimination, proposed order and proposed order
   followed by elimination. For each, the server produces an object and independently
   checks its instruction trace. Only the final object is subject to the user-supplied
   stack and text budgets. Intermediate objects are checked with the profile's 65,536
   byte stack ceiling and are never loaded. The client can decline all choices.
4. Call `hia_schedule_object` with the exact request plus a returned `choice`. The
   server reconstructs the plan, compares the complete object bytes and returns the
   base64 ELF along with replayable source and target identities. A different source,
   order or limit invalidates the old choice even if the final object would be identical.

The [example](schedule_example.py) first obtains zero eligible choices with a stack
budget of zero. It then derives a schedule from the returned graph. The ordered function
uses 48 stack bytes and 174 text bytes. The proposed order requires zero private stack
bytes and 107 text bytes. This is a structural result with no speed claim.

[The same receipt](schedule-trial.json) was observed on AMD Ryzen and Intel Xeon hosts.
Each host started two JSON and two MCP sessions. Every session performed 55 requests,
including 24 object deliveries, 17 expected refusals, 13 option queries and one guide.
The example uses a programmed client. Its results do not measure model learning. The tools rely on
hosted source admission, graph checks, the ELF checker and local Python orchestration.
They do not authorize production execution.
