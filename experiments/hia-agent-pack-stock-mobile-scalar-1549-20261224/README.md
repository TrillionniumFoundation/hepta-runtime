# Agent cold-start pack: stock hosted Mac/Android scalar object controls

This is an additive source/evidence experiment, not a profile change or deployment.
Exact Hepta source is commit `50fa70272c8f5528172b644b21d3d5630890e451` (tree
`7525e5bbc2edd81efe5c127950244954aa06df04`); exact Runtime pack is #667,
`46102e083e219838f34335c911e8729bd9bd7b47`; parent #669 contains the separate
actual x86-64 positive calls and Linux AArch64 object checks. The original pack's
five source files and verified Core bytes are read from the immutable commit and
compared with its actual prior stock VM report and dependency manifest.

The two eligible v8 effect-free scalar leaves build using each existing original
`build_core` route, with explicit `macos-arm64-scalar-object-hosted` /
`arm64-apple-macos13` and `android-arm64-scalar-object-hosted` /
`aarch64-linux-android`. Actual directly emitted AArch64 text is extracted by
independent parsers from native Mach-O64 MH_OBJECT and ELF64 ET_REL archives and
compared byte-for-byte with original emitters. The same eligible leaf has exact
identical text in both container formats. Both independently checked objects have
one public symbol, no undefined symbols or relocations; the ELF additionally
has a nonexecutable stack marker. Mach-O segment protection metadata is recorded
as actually observed, not presented as a loaded-memory protection proof.

Actual checks: four stock positive object builds, four stock no-replace refusals
with original bytes unchanged, six original unsupported v9 schema refusals (three
examples times two targets, no output), and twelve independent structural
negative controls (three malformed/mismatched inputs per object). No assembler,
LLVM, external linker or fallback is invoked. The generated archive includes
all four original actual object byte streams; report and archive have no private
device or output paths.

Only the existing narrow v8 one-function, one-block, empty-effects, wrapping
integer profiles are admitted here. The branch v9, helper-call v9 and checked
arithmetic/trap v9 examples are refused by the original profile, not silently
converted. **No Mac/Android target execution, loading, Bionic/JNI/APK, installed
Worker, MCP producer, production authority, universal backend refinement,
whole-language self-hosting or wider platform qualification is claimed.**
The source guide and prior #669 evidence remain unchanged.

Reproduce in an isolated fresh output directory:

```sh
python3 -I -B qualify_stock_mobile_objects.py --hepta <exact-clean-1549> \
  --runtime <clean-642-with-exact-667-and-669-objects> --output <fresh-output>
```

The stock original source scope guards and clean source checks run before/after.
The two target objects remain unexecuted.
