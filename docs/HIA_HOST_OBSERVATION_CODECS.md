# Observation text and filesystem codecs

This component retains the complete original UTF-8 observation owner and adds an explicit ASCII text codec and UTF-8/ASCII filesystem decoding. It does not choose a locale, change the process environment, or qualify the complete hardware/network public handlers.

## Protocol

The new request is a 64-byte little-endian header followed by the complete raw byte string.

| Word offset | Meaning |
| --- | --- |
| 0 | HOBERQ01 |
| 8 | Version 1 |
| 16 | Codec: 1 UTF-8, 2 ASCII |
| 24 | Operation: 1 replacement text, 2 strict text, 3 filesystem |
| 32 | Presence: 0 or 1 |
| 40 | Complete payload length |
| 48, 56 | Zero |

Text operations preserve the original universal newline conversion and Python whitespace stripping. An absent text observation returns None. Filesystem operation requires presence and preserves all bytes through the original surrogateescape codepoint mapping; it performs no newline conversion or stripping. Its payload encodes those codepoints as UTF-8 with surrogatepass, so undecodable filesystem bytes remain distinguishable.

The response HOBERS01 has eight words: magic, kind (text/None/decode error), payload length, error start, error end, error reason, original codec, and original operation. Error reasons 1–3 retain the original UTF-8 classifications; 4 is the original ASCII ordinal error. Invalid request and short mutable buffer returns remain 0xffffffff and 0xfffffffe.

The original HOBTRQ01 request calls the retained original entry. All nine original functions are retained and their inverse reconstructs the entire original 28,068-byte HIA source, including function names and calls.

## Qualification and construction

The unchanged original UTF-8 qualifier ran all 140,172 comparisons and 85 malformed/capacity controls on the new entry. The explicit successor qualifier ran 419,787 native calls and 149 malformed/capacity controls. It covers every one-byte and two-byte input, invalid UTF-8 boundaries, whitespace and newline behavior, all Unicode scalars, and 36 wide cases including 8 MiB boundaries and 16 MiB trimmed input.

Filesystem reference results come from actual independent CPython processes started with LC_ALL=C and PYTHONUTF8=0 or 1, using os.fsdecode. The observer checks actual filesystem encoding and surrogateescape policy before comparison. Complete input, output, and workspace bytes are retained; full-buffer suffixes remain unchanged.

The normal entry is authoring/host_observation/build_codec_native.py with --runtime, --hepta, --build, and --output. It rebuilds the entire retained observation component, normally regenerates the successor from its author, then compiles the new image with the unchanged strict compiler and batch-plan.v1 profile. The retained 60-source package is unchanged. Source/report identities are in native/host_observation_codec_sources.json.

Startup locale resolution, coercion warnings, inherited environment mutation, and complete helper/public integration require their own subsequent qualification.
