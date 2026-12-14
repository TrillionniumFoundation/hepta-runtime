# The caller's original Cancellation before submission

The earlier passenger actor creates its Admission instance inside submit.
That cannot carry a cancellation operation which already exists while endpoint
setup or an SSH master is starting. This named adapter creates that exact HIA
Admission instance earlier and binds it to at most one later original request.
There is one metadata lock, one workspace, one generation, and one original
128-bit deadline. No phase or token is copied into the request.

The original HIA Admission image still chooses queued/committed/cancelled
transitions and acknowledgements. Its operation 2 phase CAS and operation 3
token publication remain separate calls, including original journal delivery
between them. Queue publication, freeze, commit, Entry, original child spawn,
group cleanup, output capture and unique owner join remain the earlier actor.
The I/O and caller-future physical observations read the same earlier token.

`derive_actor.py` retains a complete inverse to all bytes produced by the
original `ssh_passenger/derive_actor.py`, which itself retains the complete
original actor inverse. The new adapter only selects the shared Admission base,
binds/refcounts the original capability, and exposes a physical locked view.
Five unchanged HIA policies make the runtime decisions. No Rust, Python or C
policy implementation is linked into the native runtime object.

## Ownership contract

`capability.h` defines the native embedding-owner API. Capability pointers are
held references from the native owner, not values supplied in public JSON.
Creating a cancellation leaves the Entry closure with its caller. An accepted
positive submit result takes the Entry and owns a terminal reply even if the
original cancellation has already refused it. A negative submit result takes
neither the Entry nor a request. Concurrent bindings admit exactly one request;
the other attempts release their temporary capability reference and allocation.

The accepted request retains a capability reference until its final physical
release. Releasing the caller's reference is distinct from cancelling its
future. The original CancelOnDrop operation still explicitly invokes the
original cancellation. A caller may borrow the capability while holding the
request which owns it. After request retirement, the capability's bound address
is an immutable tombstone; it never grants access to freed request memory and
cannot be rebound to renew the deadline or repeat an operation.

Legacy `ssh_direct_submit` still requires its final two option words to be zero.
The new named entry requires the actual capability and its generation instead.
Context, original deadline, generation and Entry presence must match before any
Entry or request is accepted. There are no public-slot changes here.

## Qualification boundary

`qualify.py` requires the exact Runtime 88ab source/tree and the full current D5
cold admission. It actually recompiles all five HIA members and opens them
through their actual producer; the resulting images must match the separately
qualified D5 identities. It never rewrites a D3 pin or substitutes a manifest.
The retained current SSH author's source and Git tuple are explicit additional
inputs. Its complete forked original-program transport and complete source
transformations are reused; every original assertion and case budget remains.

The original nine passenger applications and three freeze orderings execute
against the newly derived actor. Fifteen additional real scenarios cover
cancellation before any request, CAS before token publication, cancellation
after commit, cancellation after dequeue and before queue publication, owner
join while a submitter is still held, original deadlines, invalid identity,
reference retirement and 32 simultaneous attempts to bind one capability.
Full native input/work/output journals are replayed through the actual current
images, checked for a single uninterrupted Admission instance, and subjected to
six independent mutations. The C file only provides observations and scheduling
barriers; all effects and cleanup remain native.

Source construction alone is not a pass. The actual run must produce
`ORIGINAL_CANCELLATION_NATIVE_PASS`; failures retain their complete artifacts.
This does not by itself connect the public asynchronous master driver, endpoint
registry or the whole master/parent outer future. Public route, installation and
production qualification remain separate false fields.
