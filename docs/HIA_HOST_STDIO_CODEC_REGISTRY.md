# Native standard-stream configuration and fixed codec-name registry

This component implements standard-stream configuration selection and the fixed standard CPython 3.14.4 codec-name registry in HIA. It preserves the complete UTF-8/ASCII file-text and filesystem-decoding predecessor and the complete raw standard-stream selection predecessor.

It does not implement the selected codecs' character conversions, TextIOWrapper I/O, the complete fatal startup diagnostic, dynamic user codec registration, or the native filesystem locale resolver. Those remain separate dependencies of the final hardware/network helper.

## Qualified behavior

The raw stream policy retains all nine complete original C function bodies in a qualification-only reference. Ordered environment input preserves the first duplicate variable, including an empty first value. Preset encoding and error fields keep their original independent precedence. PYTHONIOENCODING is split at the first colon. The stderr error policy remains backslashreplace.

The normalizing successor performs the same fixed standard-codec lookup as the captured original registry. All 123 installed encodings source files are bound in the registry profile, including the exact inverse of the installed rot_13.py shebang. The authority contains 450 lookup keys and 118 available standard modules. Linux-unavailable mbcs/oem modules remain unavailable. The table records the canonical CodecInfo name, text-codec flag, and incremental encoder/decoder presence. No Python or C code runs in the production path.

The original raw request remains HOBIOQ01 version 1. The normalized profile uses the distinct HOBINQ01 version 1 magic. Version 2 of the original raw request remains invalid; an earlier candidate that reused it failed the unchanged malformed-input gate and was replaced. The initial direct comparison with fully initialized PyConfig also failed because raw ANSI_X3.4-1968 selection must subsequently normalize to ascii. Both original failures remain in external qualification evidence.

## Private three-buffer interfaces

All integers are little-endian u64. A normal call returns the complete response extent. INVALID is 0xffffffff and SHORT is 0xfffffffe. Input is immutable; output and workspace have independently checked extents.

HOBIOQ01 and HOBINQ01 use a 128-byte header: magic, version 1, UTF-8 mode, byte codec (1 UTF-8 / 2 ASCII), locale-present flag, locale length, codeset length, environment count, environment byte length, preset-encoding-present flag, preset-encoding length, preset-errors-present flag, preset-errors length, use-environment flag, zero, zero. Payload is ordered environment rows (u64 length followed by bytes), locale, codeset, preset encoding and preset errors. Embedded NUL is rejected.

HOBIOS01 success has a 64-byte header: magic, zero, encoding length, errors length, stderr-errors length, UTF-8 mode, byte codec, zero. Its payload is those three strings in UTF-8 surrogatepass representation. Raw selection needs 256 workspace bytes. Normalization needs 8,960 workspace bytes.

HPCNRQ01 is the independent fixed lookup request: 64-byte header containing magic, version 1, name byte length and five zero words, followed by the UTF-8 surrogatepass name. HPCNRS01 has magic, status (0 found / 1 unknown / 2 surrogate refusal), canonical-name length, text-codec flag, incremental-encoder-present flag, incremental-decoder-present flag, error-start and error-end. Found responses append the complete canonical name. Error positions are half-open Unicode scalar positions in the original name.

HOBIOF01 is a private normalized-configuration failure: magic, status (1 unknown / 2 encoding failure), error-start, error-end, and four zero words. This is a typed phase result, not the complete public fatal diagnostic.

The retained HOBTRQ01 and HOBERQ01 request domains, original capacity refusals and complete predecessor source bytes remain unchanged. Pure child role 16 is reserved for the fixed lookup module; activation in the final effect carrier is a separate integration step.

## Reproduction

Run authoring/host_observation/build_stdio_registry_native.py with --runtime, --hepta, --build and --output. The compiler is the original strict d3 profile and each module uses the existing batch-plan.v1 buffer profile. No compiler or buffer budget is increased. The builder regenerates all three HIA modules, checks their complete bytes, compiles them normally and checks all source identities again. Optional --cpython-source reconstructs the complete original qualification reference and the read-only actual PyConfig observer.

The source closure and qualification reports are recorded in native/host_observation_stdio_registry_sources.json. Qualification retains the whole 419,787-call codec gate and 140,172-case original text gate; additionally it compares 4,792 complete raw stream-policy cases, 650 real Python initializations, 11,323 complete codec lookups and 5,258 composed selection/normalization cases. Every qualification comparison records the complete input, output and workspace, with separate guard/capacity controls. These component results do not activate public Host routes or qualify arbitrary codec conversion.
