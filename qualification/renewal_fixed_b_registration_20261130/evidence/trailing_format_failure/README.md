# Trailing formatter failure

The original run 46455168302, job 141976054265, at source `5cef20ad7b21e560c6d27ab08a102fdbffae7027` failed the formatter before any Runtime compilation or focused control. The official diff removes one trailing LF from the existing session request registry test. The exact complete log is retained here; this is a failed qualification, not a passed control.

The corrected revision removes only that LF and refreshes the corresponding source record, source manifest and protocol pins. It does not change assertions, native algorithms, dependencies, authority, budget or prior evidence. The seven previously unexecuted necessary controls remain pending. No original checkpoint computation occurred.

Artifact metadata is an API identity observation; no complete ZIP readback is claimed for this failure. The preceding nextest installation is visible in the full log, and its unmeasured CPU is not treated as zero.
