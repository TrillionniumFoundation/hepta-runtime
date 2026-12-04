# Runtime historical materializer: exact-source static review

Source: Runtime `0a7727ea05da105dc13269b87c437d8f38c682f3`. This review reads the eight complete source files identified in `CALL-SITES.json`, checks their SHA-256, Git blob, size and mode against the existing 436-file static readback, and parses their ASTs. It does not import the inspected modules, execute a materializer, build an image, run a model, or qualify the current product.

## What the successful source path actually does

The public workflow calls `.github/scripts/hia_native_prepare.py materialize` once. That wrapper first creates a complete, independently owned preparation input. The exact materializer then traverses the inode, workflow, upload, public-routes, writer, current and historical source views. The source roots at these boundaries are different physical trees; their selected domains also change. The following counts are static successful-path expansions, not observed invocation counts or a wall-clock profile.

| Layer | Preparation root or view | Direct production snapshots | Internal verify snapshots | Verify after descendant returns | Total explicit snapshots |
| --- | --- | ---: | ---: | ---: | ---: |
| Current preparation wrapper | Complete selected current source to `.preparation-input` | 3 | 0 | 2 | 5 |
| Inode projection | Current 1539 bound inputs to retained 1420 (`.inode207`) | 3 | 0 | 2 | 5 |
| Workflow projection | Exact four-file inverse to `.workflow207` | 3 | 0 | 2 | 5 |
| Upload projection | Public 207 to public 190 (`.upload190`) | 3 | 4 | 4 | 11 |
| Public routes | Public 190 to writer 175 (`.public-writer`) | 3 | 4 | 4 | 11 |
| Writer projection | Writer 175 to read 162 (`.writer-read`) | 3 | 2 | 2 | 7 |
| Current projection | Read 162 to original 126 (`.current-profile`) | 3 | 2 | 2 | 7 |

These seven layers contain 51 explicit complete-selection snapshot invocations on the successful path. In particular, `upload.project`, `public_routes.project`, `writer.project` and `current.project` call their complete `verify` functions before returning; their outer `compose` or `main` calls those functions again after the next original child finishes. Those calls cannot be treated as a single verification.

The historical 126-to-58 body separately contains three complete selected-file pin comprehensions: original input, resulting output, and final original input. The 51 count excludes these three, all eight source-copy read loops, every current/retained `admit` capture, every admission terminal reread, and recipe/batch postprocessing. It is therefore not a count of all filesystem operations. It must not be multiplied by one starting tree size to claim actual bytes read: each projection has its own exclusions, restores, directory selection, and retained source fixtures.

## Additional complete reads outside snapshot

`inode.admit` checks all 1539 current bound sources, retained metadata, exact wrapper inverses, native names and owned-directory names. It runs twice inside `project` and once in the later `verify`. `check_retained` rereads all 1420 retained bound sources at both boundaries.

The upload, public-routes, writer and current admissions capture their complete current and retained graphs and then reread every distinct captured source at the terminal boundary. Their project functions invoke admission at entry and before publication; internal verification and post-child verification invoke it again. The parent layer also admits the next layer's projected graph. These are additional source checks, not snapshot calls counted in the table.

The inode reader has a local pure-computation duplication: comprehensions of the form `{k: pin(raw)[k] for k in ('bytes', 'sha256')}` evaluate the complete `pin(raw)` twice. Each `pin` calculates both SHA-256 and Git SHA-1. Some restore checks similarly repeat `read` inside the comprehension. This is a concrete possible optimization site, but its runtime share has not been measured here, and the repeated filesystem reads must not be silently collapsed into a cached-source claim.

## What the current profiler can attribute

Inode and workflow `materialize_current`, and upload/routes/writer/current `main`, start the next unchanged reader with `subprocess.run`. A `cProfile.runcall(exec, captured_outer_body)` profile captures the outer interpreter and its wait, not Python function activity inside those descendant interpreters. A large subprocess wait is not evidence of a hot outer snapshot. Preserve the first profile and its complete parent/child intervals, then use its self-versus-descendant split to choose the next exact entry to observe. Summed child times are not the enclosing wall interval.

## Narrow implementation direction, conditional on that measurement

The present-day `.github/scripts/hia_native_prepare.py.snapshot` already uses fresh no-follow directory descriptors, a streaming full SHA-256 and Git hash, before/after descriptor and path identity, exact names, and directory terminal checks. It does not use a previous scan or a metadata-only cache. That implementation is already part of this exact source; it is not a new optimization in this review.

By contrast, retained inner scans repeatedly traverse `Path.resolve(strict=True)` for every file, and their pin helpers concatenate complete bytes for the Git hash. If the first actual profile attributes significant self time to the inode layer, the smallest new candidate is an explicit current inode source profile with a fresh descriptor-relative scanner and streaming full hashes, preserving every existing snapshot invocation, exact result schema, selected name set, modes, source/fixture inverses and post-child verification. Keep each frozen retained reader byte for byte and keep its fixed original authority. Introduce a separate, exact current-to-retained relation; do not substitute a new implementation under an old pinned identity or mutate an imported old reader at runtime.

This is a source design recommendation, not an implemented or qualified change. The new scanner would need ordinary source/file controls for symlinks, file and directory replacement, add/remove transitions, mode changes, mutation during the read, exact empty files and the complete SHA/Git domains, plus actual original materialization under the unchanged 15-minute preparation job. If the profile instead attributes most time to descendants, first select the corresponding retained entry for measurement; changing the already optimized outer scanner would not address that evidence.

Deleting an internal or terminal verify, accepting an earlier digest after stat-only checks, reducing the selected domain, hard-linking supposedly independent output trees, skipping original assertions, changing the job budget, or relabeling historical execution is outside this proposal. No such change was made.

## Reproduction

Run the included `inspect_original_call_sites.py` with `--source` pointing to the exact previously verified 436-file source slice and `--output` to a new report path. The script verifies all inspected complete source bytes before and after AST analysis. Its result explicitly records zero materializer, native-product and model executions. It does not claim that the sparse source slice can execute the original full gate.
