# Current catalog and native_jobs configuration validation

This source author combines the exact current325 catalog digest with the
separately qualified native_jobs configuration schema. It keeps both predecessor
sources and proves that removing either complete delta reconstructs the other
predecessor byte for byte.

The catalog changes nine literal words in `f57/b0`. The native_jobs delta changes
`f6`, `f40`, `f71`, and `f74`, retains their original bodies in `f96` through `f99`,
and adds `f100` and `f101`. These changes are disjoint. The author applies them in
both orders and requires identical complete HIA source bytes. It also verifies
the actual destination of each catalog write and preserves the bytes beside the
64-byte catalog digest.

`INPUTS.json` pins the current325 build manifest, both source compositions, their
shared REA baseline, the catalog and its historical author, and the already
captured D6056 compiler source admission. The author executes imported Hepta
Python modules directly from verified captured source bytes and rechecks those
bytes after generation. It neither consults Python bytecode caches nor repeats
the cold native compiler admission.

The command creates a new output directory containing the composed `.hepta`
source and a composition proof. The CLI takes `--runtime` for the exact current325
source root, `--native-jobs` for the qualified generated schema directory,
`--manifest` for the current325 public manifest, `--hepta` for the pinned D6056
source checkout, `--compiler-admission` for the captured admission JSON or its
lossless gzip, and `--output` for a fresh directory.

This is source preparation. Native compilation, semantic qualification, paired
snapshot consumers, the installed owner lifecycle, and public graph integration
remain separate gates. The generated proof records these limits explicitly.
