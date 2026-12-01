# Manage-only control releases with an unchanged scientific runner registry

A control-only repair must not manufacture a different scientific runner hash.
This optional schema-2 envelope gives management code its own complete identity,
while retaining the original schema-1 runner registry and its uniqueness rules.

## Configuration and identity

Schema 1 remains supported with its existing behavior. Schema 2 has exactly
three fields: integer schema=2, job_registry, and control. The embedded
job_registry is the original schema-1 object with its current label and all
historical releases. Its release entries keep exactly directory, python,
python_sha256, runner_sha256, and files. No old runner, profile, job or intent
is rewritten. The original _release_map function is unchanged.

The control object has exactly these fields:

| Field | Contract |
| --- | --- |
| schema | hepta-colab-control-release-v1 |
| label | A valid identifier distinct from every job release label |
| base_job_release | Exactly the embedded job registry's current label |
| base_job_release_sha256 | Domain-separated canonical identity of that complete base release entry |
| directory | An absolute retained directory disjoint from every job release directory |
| python, python_sha256 | Exactly the base release's interpreter path and SHA |
| runner_sha256 | Exactly the base scientific runner SHA |
| files | Every Python source in the control directory, with its full SHA |
| sha256 | Domain-separated canonical identity of this control object without this field |

The identity function is SHA256(ASCII(domain) || NUL || canonical_json).
Canonical JSON uses sorted keys, compact separators, Python's default ASCII
escaping, allow_nan=False, and UTF-8 encoding. The base-release domain is
hepta.colab.job-release.v1; the control domain is hepta.colab.control-closure.v1.
This is content integrity under the existing private operator configuration;
it is not a signature or independent operator authorization.

The control closure must contain the six original required modules and
resource_profiles.py. account_launcher.py, hepta_colab.py, remote_runner.py,
authorize_colab.py, launch_authorization.py and resource_profiles.py must have
exactly their base-release SHA values. manage_colab.py may change as the
qualified control implementation. Additional Python files remain completely
manifested and checked. Duplicate/unknown schema-2 fields, incomplete closures,
overlapping directories, incompatible modules or changed interpreter identity
are rejected. No CLI path or release override is added.

## Routing

| Action | Selected code |
| --- | --- |
| manage, including manage help and scoped bind | Complete verified control closure |
| authorize | Original job registry current release |
| run help | Original job registry current release |
| run existing job or existing key | Original immutable runner mapping from the valid ledger |
| run absent key | Original current release, only after existing read-only ledger verification |

Only selected source bytes are opened and verified, as in the original
dispatcher. Invalid schema-2 metadata fails closed before selection. Corruption
of an unselected control file cannot redirect an old scientific job.
Every source in a selected control closure and the resolved interpreter are
verified by the original _verify_release function. Its safe paths, ownership,
mode, symlink, hardlink, bytecode and unmanifested-code guards are unchanged.

The old dispatcher rejects schema 2 at its original schema check. It cannot
silently ignore the control closure. Schema 2 does not put a duplicate scientific
runner into the registry, change its hash with a comment, or weaken uniqueness.

## Qualification scope

The completed offline gate was one fixed run of the 36 existing dispatcher tests
and 12 new control-envelope tests. The existing tests exercise manufactured local
ledger rows and copied fake SDK fixtures. The new tests only build dispatch
plans; they do not execute management/provider actions. No real credentials,
provider calls, allocation, original journal change or source installation is
part of this qualification. The separately qualified absence manager's 18
methods and 70 controls are preserved, not rerun as a new result here.

## Activation and rollback boundaries

This document is a plan, not an installed-release receipt. Prepare a new
immutable dispatcher and a separate complete control directory, with the
original job-registry releases and scientific runner bytes retained.

Activation must first save the complete original launcher and release-map bytes,
full hashes and metadata versions. Stage and verify both immutable code
closures without changing active routing. Then install a fail-closed launcher
fence with an exact native compare-and-swap. The fence refuses new normal-entry
calls and does not terminate calls already running.

A separately reviewed bounded drain must observe the original launcher,
dispatcher and retained management entry processes finish, with PID/start/boot
identities and the fence/map versions held fixed. This has an explicit
normal-entry premise: it does not exclude an administrator directly starting
retained scripts or using a previously captured entry descriptor.

While the fence remains active, compare-and-swap the original map to its exact
reviewed schema-2 bytes. Verify the complete new closure and then compare-and-swap
the fence to the new pinned-dispatcher launcher. Preserve file ownership, modes,
ACLs/xattrs and directory durability barriers. A changed version aborts; an
unknown acknowledgement requires reading the original identity, never blindly
repeating a write. These are separate guarded transitions, not a globally
atomic system switch. Until schema 2 is installed, failure may restore the
exact original launcher by compare-and-swap.

Before any journal reaches allocation_absent, the map can be restored to its
exact original bytes and then the launcher restored. Saved observation evidence
must not be deleted. Once a real allocation_absent proof has been committed,
automatic downgrade to old management code is forbidden: that code does not
revalidate the new proof, and an old reconcile would reopen allocation_unknown.
Retain a proof-aware controller and the historical evidence; use a reviewed
forward repair or explicit conservative migration if recovery is needed.
Scientific jobs keep their original runner routes throughout.

Real reconciliation proceeds under the existing session authorization with
source-bound receipts; this document does not itself perform it.
It uses only the three existing request identities, never a new request key,
and at most a fixed pair of scoped read observations per identity. Normally
each reconcile has one assignment preflight GET plus the helper's three proof
reads. Current absence does not establish historical POST failure, exclude a
future delayed allocation, or make the provider reads an atomic snapshot.

## Completed routing qualification

The unique frozen run completed 48 methods and 96 controls with no failures,
errors, skips or retries. Combined owner and reaped-child CPU was 3.721927
seconds; wall time was 4.173837749985978 seconds. The original 18-method absence
gate was not rerun. Real provider calls, cloud allocations, credentials, model
calls and active-source/original-journal writes were all zero.

Full child result SHA-256:
fdb9f8fed9ddda6bc8f49195ef44a33b6558fb3244d57620d483d540fe4c4f3f.
Owner result SHA-256:
34818dafd0fa2ccc2b58e8825e3b6f7fb2927a647bc56dcddf5db732607873f0.
The gate qualifies local routing with manufactured ledgers and fake SDK
fixtures; it does not prove provider behavior or an installed operational state.
