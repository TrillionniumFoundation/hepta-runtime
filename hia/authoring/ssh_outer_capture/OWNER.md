# The caller future for the whole master operation

The active master/passenger parent produces its terminal reply only after the
original passenger has completed and master retirement has been attempted.
Its overall failure bit includes a master cleanup failure even when the embedded
passenger result succeeded. The caller's original HIA future therefore cannot
observe the raw passenger result as its owner reply.

`reply.pseudo` authors a small HIA projection of the complete terminal parent
reply, or a terminal master startup failure before a passenger exists. The
projection binds the original capability, generation, master identities,
passenger identity and absolute 128-bit deadline. It refuses active/READY or
released parent records. A passenger error remains the primary error and all
master failure/cleanup/diagnostic fields are retained as context. A successful
passenger plus failed master cleanup becomes an error without borrowed output.
Internal reasons 705 and 706 identify master cleanup and startup failures.

The original `ssh_capture_future` graph remains unchanged. Native integration
must initialize that future before setup, feed it only this whole-owner reply,
preserve its ready-first timeout and post-reply active checks, and run the
original separate phase-CAS/token publication for CancelOnDrop. The independent
owner continues cleanup after the caller's future finishes or is dropped.
Public output/error formatting still requires an explicit integration.

Source authoring is not execution qualification. The composition record keeps
actual-native, whole-master outer-future, public-async and production flags
false until each corresponding domain has actually executed. The original
caller cancellation capability and the complete earlier master/passenger
native domain are dependencies, not replacement evidence for this new graph.
