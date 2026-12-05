# Native CPython startup option policy

This component extends the retained HIA locale startup policy with the environment-option parsing performed by the GIL-enabled CPython 3.14 profile used by the original remote helpers. All fifteen functions from the prior locale policy remain present with exact inverse AST proofs; requests beginning with HOBSPR01 enter the complete prior implementation.

## Core request and result

HOBSOQ01 is a 64-byte little-endian header containing magic, version 1, environment entry count, environment byte length, and four zero words. The payload is the complete ordered environment vector: each entry is a u64 length followed by those raw bytes. Embedded NUL is rejected. Lookup preserves the first matching environment entry, including an empty first entry.

The result is HOBSOR01, a 128-byte header followed by any complete fatal startup diagnostic. Its words contain magic, status, integer digit limit, use-hash-seed flag, hash seed, CPU-count override, import-time mode, tracemalloc depth, thread-inherit-context flag, context-aware-warnings flag, GIL-enabled flag, frozen-modules flag, fatal identifier, diagnostic byte length, and two reserved zero words. The raw return is the complete result extent. Invalid input returns 0xffffffff; insufficient output or workspace returns 0xfffffffe without partially publishing a response.

The policy preserves the original option order, integer conversion rules, unsigned hash-seed conversion, exact accepted values, defaults, and full fatal stderr. PYTHONHASHSEED, PYTHON_GIL, PYTHONPROFILEIMPORTTIME, PYTHONTRACEMALLOC, PYTHONINTMAXSTRDIGITS, PYTHON_CPU_COUNT, PYTHON_THREAD_INHERIT_CONTEXT, PYTHON_CONTEXT_AWARE_WARNINGS and PYTHON_FROZEN_MODULES are covered. The retained preinitialization policy still has its earlier error priority.

## Reproduction

Run authoring/host_observation/build_startup_options_native.py with --runtime, --hepta, --build and a new --output directory. The compiler checkout must satisfy the original NativeBuild admission. The builder recreates the startup policy, codec and new option source through their normal authors, compares all complete outputs, and freshly compiles the three native modules using the existing batch-plan.v1 profile. It verifies that every source file's bytes, mode, inode and modification time remains unchanged.

For qualification only, --cpython-source selects the complete captured CPython source tree. The reference author validates the complete original file Git blob identities, extracts thirteen whole original C functions, and supplies a separate environment adapter. That C reference and the small read-only live PyConfig observer are test inputs; production option parsing is implemented in HIA.

The complete original 1,164-case locale/startup gate runs unchanged against the successor module. The new gate compares 5,186 whole-function cases, 143 protocol and buffer controls, and 102 actual CPython process startups. It records complete response bytes and all native input/output/workspace buffers, including guards. Actual PyConfig observation retains the GIL through PyDLL. The qualified images are byte-identical to the separate normal build's images.

## Remaining integration scope

This is the core environment-option parsing component. It does not qualify a complete helper startup, native filesystem locale discovery, PYTHONIOENCODING stream initialization, additional text codecs, allocator or module-path initialization, or public hardware/network/service behavior. The GIL-enabled build domain is explicit. Later runtime effects of accepted options remain separate from their initial configuration parsing.

The source inventory and its qualification report pins are in native/host_observation_startup_options_sources.json. Earlier rejected author and observer attempts remain in their original evidence directories.
