# Native service observation coordinator and Python-time command profile

The final candidate consists of a native HIA service coordinator, native HIA command ownership, the fixed observation and result children, and a mechanical syscall carrier. Python authoring and reference programs are development tools. The production images contain no Python interpreter, subprocess implementation, or foreign floating-point callback.

## Command interfaces and ownership

The HOBCRQ01 command request retains its entire existing raw nanosecond interface and all original command functions through a checked inverse relocation. HOBCTQ01 has the same complete 128-byte header and argv/environment/stdin vectors; word 64 contains a positive binary64 timeout of at most 300 seconds. Its workspace is HOBTWS01. Both profiles return the existing HOBCRS01 complete stream borrow. A borrow remains owned until release, and growth does not execute the child again.

The timed profile reproduces the original helper's actual PyTime clock conversion, binary64 endtime addition and subtraction, pre-poll nonpositive check, ceil-to-milliseconds, strict post-poll greater-than check, stdin-first descriptor order, 4096-byte input writes and 32768-byte output reads. After EOF it reproduces the remaining-time observation, public wait observation, separate internal wait observation, WNOHANG polling and exponential delay capped at 50 ms. Positive sleep conversion follows the actual CPython C API. ECHILD follows the original successful zero-status behavior.

Effect 40 is only Linux clock_nanosleep with CLOCK_MONOTONIC and TIMER_ABSTIME. HIA supplies the complete timespec and owns retry decisions. Repeated EINTR uses the same absolute deadline. The carrier validates the request span and arguments; it does not decide timeouts or implement service policy.

## Service interface

HSCORQ01 remains a 128-byte header followed by complete service-name and initial-environment vectors. The coordinator owns the shared 15-second binary64 deadline and each min(3.0, remaining) command timeout. It preserves all 26 other original coordinator functions exactly. User-manager environment replacement, original UID and runtime-directory checks, Linux system/user resolution, and launchd system-domain behavior retain their original order.

The final result is HOBLRS01 followed by the complete services JSON value. The fixed HSCFC001 144-byte descriptor contains thirteen actual native entries: coordinator, system IO, command, text, fields, numeric lexeme, numeric value, canonical paths, SHA, namespace, errno, Linux service result, and launchd result. Pure service children use effects 38 and 39. The original six observation child roles remain unchanged.

## Evidence

The complete original raw-process gate passes through both command profiles: 74 actual cases and 146 malformed controls each, including complete 33-MiB streams, input, PATH/env behavior, timeout, signal, descriptor and borrowed-result ownership. Four additional real cases cover closed pipes and ignored SIGCHLD/ECHILD behavior.

A differential gate executes the unchanged actual CPython _communicate, public wait, _wait, remaining-time, timeout and exit-status methods against controlled mechanical observations. All 1,588 complete policy cases pass, including 743 timeout cases and 47,824 native invocations. This gate found and corrected the previously omitted public wait clock observation.

A separate qualification-only interposer observes the actual compiled CPython select.poll and time.sleep C implementations. All 275 cases pass: 125 poll and 150 sleep cases, with repeated EINTR and positive, equal and expired absolute deadlines. Its 1,300 native continuation calls retain complete buffers. The interposer is never included in a production image.

The complete original service helper passes 1,446 differential clock-boundary cases through the actual HIA coordinator and both HIA result children, including 25,254 root invocations, 3,246 result-child calls and 5,131 growth transitions. Complete business values, command timeouts, argv/environment and effect order match. The separate full physical 44-case gate also passes, including per-probe and total-budget timeouts, Linux scope resolution, launchd behavior and streams around 8 MiB.

The timed carrier retains all 200 original bundle cases, 30 refusal cases and 147 descriptor cases. Its unchanged complete carrier image also passes the existing five 33-case audit profiles.

## Normal construction and integration scope

Run authoring/host_inspection/build_service_timed_native.py with --runtime, --hepta, and a new --output directory. It reproduces the complete original observation sources and boundaries, both coordinator sources, command source, service boundaries and all compositions; it normally compiles all thirteen fixed inputs and verifies all current source bytes and filesystem identities are unchanged. Production and qualification symbol-alias libraries are reported separately. Original compiler limits and batch-plan.v1 buffers remain in force.

These gates qualify the command/service observation component. Complete startup locale resolution, native remote helper deployment, the public Host controller, and whole installed runtime delivery retain their own integration gates. The mechanical test controls do not establish arbitrary Python signal-handler behavior.
