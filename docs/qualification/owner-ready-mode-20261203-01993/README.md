# Owner identity control under both caller umasks

The original hosted current-installation gate on Runtime `623b05007ccd877e3261f05f9d0f1c18b706cd0e`
failed one of 19 controls at the expected owner-identity rejection:
[job 144043773258](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47045387038/job/144043773258).
Its altered ready file was created by the test runner under umask 022 and had
mode 0644. The production reader correctly rejected file custody before it
could reach the intentionally wrong kernel boot identity. The fixture's
private child independently sets umask 077; that did not set its parent mask.

The retained isolated reproduction confirms the unchanged production reader
rejects mode 0644 under umask 022 and reaches the wrong-boot rejection under
umask 077. The corrected original test explicitly checks both boundaries:
0644 must be refused for custody, then the same bytes at 0600 must be refused
for the original owner identity. Its administrator pin and wrong-owner
control assertions remain. No production code, timeout or selected source
was changed.

The exact corrected method passed on the named Desktop under both caller
umasks 022 and 077, in 0.553470 and 0.513116 seconds including process setup.
Original remote job `1a23a7e5f08-e37d-2bb9` on Mac used the existing
Desktop SSH route and completed with exit zero, complete durable output and
terminal publication confirmation. The full 3,172-byte report has SHA-256
`ba4973fbaf1f6e33aa0388cf6bdea602f82f6f7496323c4456e63a50bd541bed`.

The preceding full Desktop control run is also retained. It ran 19 tests in
44.909 seconds and had the same mode assertion failure **and a separate
15-second timeout in the original 2 MiB stream test**. The latter remains an
open transport/control failure; the two targeted successes do not replace
that complete result. Its unmodified 5,912-byte stderr has SHA-256
`16e3907777b47a4e9c1183cc95797a8314fe4afe2b5df5fc53148abd9c93a1d1`.
The original remote job was `1a23a7b85d3-e37d-2b8c`, terminal failed, exit one,
with complete durable logs. No model or product installation was invoked.
