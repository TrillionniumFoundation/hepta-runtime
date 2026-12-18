# Explicit catalog compilation and metadata batches

This source change addresses repeated complete-owner reads inside the original
catalog's 180-second construction boundary. It is based on Runtime
`516ef261f7e1c064db66536582aad6f89b595744`; its actual R2 timeout remains a failure.
The seven native compiles completed in that run, but construction timed out
before the pack result and the complete admission receipt. The original author
subprocess took 0.465 seconds; the much larger interval before its receipt also
included source admission.

`CurrentPublicCompiler.compile_members` validates the complete explicit request
set before the first compile, then invokes the unchanged underlying current
compiler once per source. Its cold/G3 choice, original 20/10/3 producer limits,
complete original producer directories, and original seven capacity profiles
are unchanged. The public wrapper uses one local descriptor between independent
full checks. Every member relation is read before and after the batch; original
source identities, public file bytes and physical identities are checked before
any result is returned. Failure leaves evidence but returns no partial result.
Its local callback becomes unusable on both return and exception. The ordinary
single compile/admission APIs retain their independent complete checks.

The exact `admit_members` method from peer commit `095b1b01` is retained.
`public_current_build_custody.admit_members` additionally captures every actual
receipt, original/public source and image copy before semantic use, validates
the original per-member ownership relation, then rereads the whole captured
input set. It does not create a replacement `build.json` or represent G3
ownership as one compiler image hash.

The catalog uses these explicit batches and groups its pure captured-source
work between full checks. The complete original 9,823-byte constructor remains
recoverable by its existing whole-document inverse. Every original assertion,
raise, nonidentity refusal, and both actual link/pack invocation ASTs are
unchanged. All seven actual producers are still fully admitted by `CompilerPair`;
the whole output directory is captured before its first semantic read and
retained through all existing final rechecks. The original loader, supervisor,
six behavior tests, 492 calls, 180-second construction deadline and 600-second
control deadline are byte-identical to the base.

`SOURCE_CONTROLS.json` and the complete logs record **117/117** source controls,
with zero skips, expected failures, unexpected successes, or HIA entry calls.
They include original real map/close controls without target execution, complete
492-call raw-buffer fixture readback, changed bytes, same-byte inode replacement,
mid-batch original producer changes, late public output changes, final-boundary
mutation, and independent admission after a failed batch. Fixtures are explicitly
synthetic and do not grant native qualification.

The complete Runtime source binding must be regenerated in the integration
successor before actual catalog execution. This source result does not establish
that the new construction passes 180 seconds and does not inherit the failed
R2 run or the original 492-call native qualification. Run the unchanged current
catalog qualifier against that exact successor and retain its own raw results.
