# Desktop pidfd control repair v2

This is a control-only amendment to the retained failed Desktop preflight. It does not retry the original key, re-stage assets, install dependencies or alter the official SCAN program. The original v1 carrier and failed H job remain evidence.

Root observed that CPython3.13.12 lacks both Python wrappers, while process-linked libc exports both interfaces and actual self pidfd + signal0 succeed. pidfd_libc.py declares the public glibc2.39 prototypes with ctypes, uses flags0/infoNULL, preserves errno and accepts only self signal0 and owned-child SIGKILL. It does not use raw syscall numbers, fallback PID kills or any externally supplied PID/signal.

The owner still enumerates its own direct/adopted children, opens a pidfd, verifies PPID==ownerPID and only then signals that pidfd. Existing direct process-group timeout cleanup, subreaper prctl/readback, wait/reap and PASS criteria are unchanged. The actual self check runs before any model and is later retained as PIDFD_PREFLIGHT.json. Failure before directory creation remains in H logs; no retrospective receipt is invented.

New source: /home/qian-qi/wsp_weightcode_scan_replay_desktop_source_20261215_5177_pidfd_v2
New create-only owner directory: /home/qian-qi/wsp_weightcode_scan_published_replay_desktop_20261215_5177_v1/attempt_pidfd_v2
Original science output remains /home/qian-qi/wsp_weightcode_scan_published_replay_desktop_20261215_5177_v1/paper_out. Both old attempt_v1 and paper_out/runs must be absent at admission; no delete or overwrite is permitted. Existing ENVIRONMENT_BINDING is pinned to 9cdd6ecedf83560c44d9b907364dc5aea5a02d72338a712b97388143ed48a3b4; the original full environment and source/data byte gates still run. No new profile is fabricated.

Use H_SOURCE_STAGE_REQUEST.json once to place the12 source members and parse their Python syntax, without import or scientific execution. This stage only creates its new source root and sibling staged receipt. Then root reviews/readbacks and dispatches the separate SCIENCE_REQUEST.json once. The new request retains original1CPU/4GiB H,350/351CPU,8GiB childAS,256MiB file,360s console/420s H caps. There is no auto-stage-to-science and no retry after UNKNOWN.

Six supporting files are byte-identical to v1: common.py,environment_binding.py,result_audit.py,SOURCE_BINDINGS.json,UPSTREAM_TREE.json,PROTOCOL.json. The old protocol remains as original scientific contract; CONTROL_AMENDMENT.json documents only the owner API/path/receipt change. Imports from the supplied source are not executed by this package author; primary header was read statically. This package has0H/ctypes/model/test execution and0ref updates.
