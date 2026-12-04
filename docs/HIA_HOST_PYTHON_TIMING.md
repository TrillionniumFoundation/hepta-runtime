# Native Python time arithmetic

The production modules implement the original positive-time Python helper arithmetic using HIA integer instructions. They contain no Python interpreter or foreign floating-point callback. Authoring and qualification programs remain development tools.

## Private wire interfaces

Both inputs are exactly 64 bytes: eight little-endian u64 words containing magic, version 1, operation, x, y, and three zero words. The original HPTMQ001 interface admits operations 0–4. The successor also admits HPTMWQ01 operations 5–6, whose y word must be zero. Results use HPTMR001, version 1, result word, and a zero word, for a complete 32-byte response. Input, output tail, and zero-capacity workspace guards are retained.

| Operation | Original arithmetic |
| --- | --- |
| 0 | PyTime_AsSecondsDouble for nonnegative signed 64-bit nanoseconds, including its exact whole-second branch |
| 1 | Binary64 addition of finite nonnegative values |
| 2 | Binary64 subtraction, retaining the result sign |
| 3 | Binary64 multiplication by 1000 |
| 4 | Ceiling to a nonnegative u64 less than 2^64 |
| 5 | Binary64 multiplication by 1e9 |
| 6 | Positive _PyTime_FromSecondsObject with timeout rounding to signed 64-bit nanoseconds |

Invalid input and nonfinite or unrepresentable results return 0xffffffff. Insufficient output capacity returns 0xfffffffe. A successful invocation returns 32. No workspace bytes are changed. Finite arithmetic uses nearest-even rounding; sleep conversion follows the actual CPython C API. The successor preserves the full original private request domain and all fourteen original functions through a checked inverse relocation.

## Qualification

The scalar leaf was compared against the actual CPython 3.14.4 clock C API and Python binary64 arithmetic in 276,125 complete calls, including all positive finite exponent classes, mantissa boundaries, random clocks, cancellation, and service deadline boundaries. The wait successor completed 142,060 additional calls against actual multiplication and the exported C timeout conversion, with 121 malformed and capacity controls. Its retained scalar profile repeated all 276,125 calls with the same complete corpus digest.

Every native request, complete output, workspace, and guard is retained in the qualification corpus. These arithmetic gates establish private arithmetic behavior. The complete command policy, service coordinator, locale startup, and public Host controller have separate integration gates.

Run authoring/host_inspection/build_python_timing_native.py with --runtime, --hepta, and a new --output directory to reproduce both complete HIA files and compositions and compile both through the ordinary NativeBuild path. The original compiler limits and batch-plan.v1 buffer profile are unchanged. The builder verifies that all current runtime source bytes remain unchanged.
