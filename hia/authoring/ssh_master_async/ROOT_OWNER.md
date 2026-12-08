# Per-request root continuation

This component keeps the original `ssh_master_root.hepta` policy. Each caller
owns a 57,344-byte state and the admitted code address until successful
retirement. No API accepts code or state addresses from a public request.

`start` copies one complete initial request and invokes HIA without a filesystem
effect. `step` applies at most one selected original effect and returns its
actual kernel receipt to HIA. `advance` accepts only an original removal
request in a terminal state; HIA checks the original generation/context/root.
`view` copies a complete read-only observation under the same lock. `retire`
refuses a live parent descriptor, pending operation, retained original root or
fault. A rejected operation never authorizes replacing an owned workspace.

The syscall instruction selection is reproduced by a complete inverse relation
to the original root carrier. The changed operands address caller-owned state;
the effect counter observes attempted syscalls. A try-lock rejects recursive
and concurrent access. A copied state is invalid because its physical address
must match the retained self identity. Reclamation still requires the caller
to hold its reference; this API does not turn untrusted pointers into handles.

Filesystem syscalls can block. One-effect continuation does not make them
nonblocking. Public integration needs the original owned filesystem worker and
its cancellation, drain and join obligations; it must not run a potentially
blocking filesystem syscall directly inside the public event loop. This source
does not claim that public integration or production activation has occurred.

The private C executables provide framing, fixture paths, sockets, observations
and scheduling. The runtime shared object contains only assembly and the
freshly compiled HIA image, has no undefined runtime imports, and owns no mutable
global state. Current compiler admission and every original root semantic guard
remain in the complete original programs. The new concurrency fixture holds
32 independent roots and exercises one real concurrent call against a held
state. Complete journals preserve both full workspaces and outputs, with an
independent native readback and explicit synthetic corruption controls.

Qualification is a separate action. An unexecuted author or successful assembly
is source evidence only; an actual qualification report records its exact
Runtime, compiler, independent author, native artifact and execution identities.
