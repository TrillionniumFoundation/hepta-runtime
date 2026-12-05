# Native Python command capture: qualified FD and timing component

This successor is an internal dependency for the original hardware and network
helpers. It does not activate any public Host route. All command, retry, error,
FD enumeration, timeout, wait and formatting policy is HIA. The assembly carrier
only executes admitted raw operations and checks ownership and complete extents.
The retained command, locale, service, JSON, repr and exception modules are
unchanged.

## ABI

HOPCRQ01/version 1 retains the complete original 128-byte command header and
length-prefixed argv/environment/stdin buffers. Timeout at byte 64 is a positive
binary64 number no greater than 300. Byte 72 selects the original CPython
close-on-exec cache: 0 known supported, 1 unknown, 2 unsupported. Bytes 80..127
are zero. No environment entry or stream is truncated.

HOPCRS01/version 1 has the complete 128-byte borrowed-stream response, with
HPCERR01 at byte 88, original failure phase at 96, operation at 104, filename
presence at 112 and zero at 120. Success and timeout have zero failure metadata.
HOPCRP01 is the same response with complete streams packed into the output.
Effect 41 is admitted only in an actual child for this request magic. Its six
selectors are owned-FD query, prlimit64, close_range, raw close, F_GETFD and
F_SETFD. It does not decide fallback, retry, bounds or error handling.

Pipes remain blocking as in the original subprocess implementation. Read and
stdin write quanta are 32768 and 4096. All original binary64 timing and
PollSelector/wait calculations are retained as complete inverse-proven imports.

The child FD policy includes both close_range calls, all three original CLOEXEC
cache states, the complete /proc/self/fd records, low directory FD zero, original
non-retrying open/getdents failures, both original Py_MIN sysconf observations,
the signed 32-bit getdtablesize result, and the complete brute-force bounds.
Signal-restore and best-effort fallback-close errors remain ignored where the
original ignores them.

## Qualified evidence

The source revision is 212630 bytes, SHA256
081054158123ce4008ec41ab26666c792df95a646f7ddd8b0ee31626205c55b9,
52 functions / 970 blocks / 3766 operations. It uses unchanged strict d3 compiler
and batch-plan.v1 limits. The original 38 imported functions have full AST and
call-relocation inverses.

The original C FD gate uses 13 unchanged whole CPython/glibc functions, the
unchanged linux_dirent64 struct and actual Py_MIN macro. The reference builder
checks complete primary source files and exact insertion spans before compiling
the qualification-only oracle. That C oracle is never a production dependency.

- 624 FD cases, 1273225 original events, 1282222 complete three-buffer replays,
  including the full 1048576 bound, all CLOEXEC states and complete directory streams.
- All 1588 retained original timing cases: 845 completions / 743 timeouts,
  41448 native calls, complete clock and wait traces.
- The original 74 physical command cases and 146 malformed controls are retained
  for the old ABI on the new carrier, with four original extra timed/reap cases.
- The new ABI repeats the complete 74 physical cases and 146 malformed controls,
  including 33 MiB streams, stdin, inherited FDs, closed standard FDs, argv/env
  boundaries and full raw stream comparisons.
- 102 actual process-local kernel-filter cases compare unchanged subprocess.run
  in the complete original fixed-PATH-helper fork domain. Filters exercise both
  close_range calls, proc open failure, getdents EINTR and prlimit failure.
  The parent descriptor set, inode identity and inheritability are unchanged.
  These filters exist only in fresh qualification workers; no host policy changes.

Full failing predecessors and all original/native buffers remain in evidence.
The final source tree contains the current component and reusable qualification
code; it does not contain those intermediate implementations.

## Remaining integration boundaries

This is not a claim of arbitrary subprocess.run equivalence. CPython 3.14 can
choose glibc posix_spawn for an absolute argv[0]; its fault behavior differs.
The actual fixed hardware/network command names in the original inspect.rs are
sysctl, pmset, ip, ss, ifconfig, netstat and lsof, all without a slash, and therefore
use the original fork path. The actual absolute-path fault counterexample is
retained separately. Existing absolute-path normal qualification is not relabeled
as fault qualification.

Parent Popen-constructor close/error-pipe exception ordering and the original
_active / __del__ nonblocking child lifetime still require a successor. The current
generic capture failure cleanup must not be used as proof of that lifecycle.
Complete original _communicate I/O-error behavior, helper text/JSON/exception
composition, actual startup locale codecs, helper output and all public routes
remain integration gates. Production activation is held until those gates pass.

## Normal reconstruction

Run authoring/host_inspection/build_python_capture_native.py with --runtime,
--hepta and a fresh --output. It regenerates and checks the complete retained
locale/service author outputs, compiles all 23 HIA modules, and assembles the
carrier with the original as/ld -Bsymbolic path. No dynamic runtime libraries or
ELF relocations are accepted. All source bytes, modes, inodes and mtimes must
remain unchanged during the build.
