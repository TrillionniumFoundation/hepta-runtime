# Selected Worker launch capture — common source candidate

Parent: `6a126b936e84111870b885cfd0743916f049dcc8`. This commit freezes the six source files listed in SOURCE_CONTROLS.json after normal Rust 1.95 formatting and normal REA regeneration. It does not transfer qualifications from older source versions.

## Changes

Selected Workers capture the original systemd/cgroup identity before the sole Worker spawn, within the original deadline. Selected launches retain their systemd unit and use no detached fallback. Unselected launches keep their existing behavior. The full terminal cgroup observer remains read-only: this commit grants no lease release, reference retirement, unit cleanup, or garbage collection authority.

The c703 feature tests now exercise the already enforced refusal of unsupported leaf/ARM operator profiles, preserving positive baseline preparation and both Core/native supplied-object validation scenarios. Default-profile positive test bodies remain in place. No production admission rule is weakened by these test changes.

## Observed source controls

Original process `1a272101701-10ced-158a5` finished successfully with complete durable output. The original 29 REA integrity tests and 12 launch AST tests passed. Mapping, normal formatting, and diff checks passed. The regenerated REA document changes exactly five source-inventory leaves; all 229 open tools and qualification state remain unchanged. Three original cross-language fixture rows are retained.

These source controls do not execute the compiled Rust variants or prove a real selected Worker used these new launch settings. The four original Cargo configurations, release build, and real systemd Worker gate must run against this exact commit. The older c703 test failure (83 pass / 36 fail) and earlier preparation holds are retained as historical failures, not overwritten.

## Evidence

SOURCE_CONTROLS.json and the adjacent logs are original bytes. process-terminal.json is the original authoritative terminal record. CAPTURE_STATIC_REVIEW.md is the independent source review. profile-scaffold-cleanup.patch is the final simplification relative to the earlier reviewed candidate; the Git commit itself provides the complete parent-to-candidate diff.
