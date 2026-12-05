# Complete Python JSON string exit

This HIA successor retains every one of the 63 functions in the frozen Python
JSON component, with a complete function-name/call relocation inverse and no
call redirection. HPJSRQ01 (parse/render) and HPJFRQ01 (float) keep their complete
original domains, controls and explicit private parse/encode budgets.

The additional HPJQRQ01/32 request is four little-endian words: magic, version 1,
complete UTF8-surrogatepass byte length and zero, followed by the complete string.
HPJQRS01/32 returns magic, version 1, complete fragment length and zero, followed
by the exact original json.dumps(..., ensure_ascii=True) JSON string fragment.
Text such as null, true, a number or an object remains a quoted string.

The entry reuses the original complete quote_span and Unicode decoder. It does
not parse the supplied text as JSON. Every code point, including lone surrogates,
keeps the original Python escaping rules. Invalid UTF8-surrogatepass input is
rejected. The original HGRWS002 growth reply requests kind 1 workspace or kind 2
output; the minimum workspace for this entry is 32768 bytes. Complete input,
output and workspace guards and full independent replays are qualification gates.

Normal construction uses authoring/host_inspection/build_python_json_string_native.py
with --runtime, --hepta and fresh --output. It rebuilds the retained original
19-module JSON dependency closure and this successor under unchanged strict d3
and batch-plan.v1 limits, requiring all source bytes/modes/inodes/mtimes unchanged.

Qualification invokes the unchanged original JSON, float and private-budget gates
against this successor and independently compares the new entry to actual
json.dumps for all 1114112 Unicode code points, complete random strings, every
single-byte code point, malformed input and capacity controls, and whole buffers
around 8 MiB and through 16 MiB + 1. Complete original observations and native
three-buffer states are retained.

This component supplies a fixed pure child for command/helper composition.
Actual CPython hardware C-stack admission, complete locale codec startup,
command exception lifetimes and public Host integration remain separate gates.
No public route is activated by this component.
