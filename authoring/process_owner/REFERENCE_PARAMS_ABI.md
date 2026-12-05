# Process reference parameter projection

Global 111 can admit the explicit HPRPPQ03 domain in this independent
successor. The complete existing HPRPRQ01, HPRPPQ01 and HPRPPQ02 domains,
including every original function and whole-buffer behavior, remain
unchanged and reconstructable.

Input is the original 64-byte parameter frame with magic HPRPPQ03.
All other fields are identical: version 1 at 8, canonical Value byte
length at 16, original method id at 24, zeros at 32..56, then the exact
canonical Value. This is the original Value domain, not arbitrary raw
JSON deserialization.

All original 12 struct definitions and typed diagnostic precedence are
preserved. A typed error returns the same HPRPRS01 bytes, before any
configuration or filesystem access.

Success retains the original 128-byte host/job-id projection, changing
only its magic to HPRPXR03 and defining these previously zero words:

- offset 64: original valid_name predicate for methods 2..5; zero otherwise
- offset 72: original wait timeout for method 4; zero otherwise

Method 2 is ProcessRefParams, 3 is ProcessReadParams, 4 is
ProcessWaitParams, and 5 is ProcessCancelParams. Job-id validation is
exactly 1..128 UTF-8 bytes, ASCII alphanumeric or ._-@. The gateway must
return the original invalid-job-id message before reading configuration
when this predicate is false. The decoded job-id is retained in full
even when invalid; it is not truncated for diagnostics.

Wait uses timeout_seconds.unwrap_or(10).min(30), including full u64
typed values. It does not change the original typed rejection of a
floating-point number, negative integer, or non-number.

The complete original 2154 parameter corpus plus new id/timeout/Unicode/
9 MiB-width cases yields 2356 qualification inputs. All 6981 retained
complete outputs, 150 retained whole-buffer controls, 76 malformed
controls, and typed errors are checked. Job-id predicates are compared
through the original complete load_record observer; the complete
original wait_job source binds the timeout rule.

This source package does not itself activate a public Process route.
Normal compilation uses scripts/hia_native_build.py with the original
strict d3e2c901 compiler, transport image, and batch-plan.v1.
