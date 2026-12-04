# Native Host glob observations

The eight glob patterns used by the complete original hardware and network
helpers have an independent native HIA implementation. The current component
passes actual filesystem comparison and complete original CPython/glibc
syscall comparison. It does not activate the public Host route or qualify the
complete hardware/network helper.

## Private request and complete result

HPGLRQ01 has a 64-byte header, with little-endian words:

| Offset | Value |
| --- | --- |
| 0 | HPGLRQ01 |
| 8 | Version 1 |
| 16 | Pattern selector, 0 through 7 |
| 24 | Filesystem codec: 1 UTF-8, 2 ASCII |
| 32 | Complete directory-path byte length |
| 40, 48, 56 | Zero |

The complete raw directory path follows the header. Embedded NUL is refused.
The selectors are *, hwmon*, temp*_input, power*_average, power*_input,
fan*_input, freq*_input, and card[0-9]*/device. They are exactly the patterns
in the original embedded helpers; this protocol is not a general recursive
glob API.

The existing HOBLRS01 outer result carries HPGLRS01/64 and all matched names.
The inner words are magic, version 1, selector, codec, entry count, payload
length, zero, zero. Each payload entry has two lengths followed by the complete
raw relative name and the complete decoded name. Decoded names use UTF-8
surrogatepass to represent the original filesystem-decoded Python codepoints.
The card selector includes /device in both representations.

Each result is sorted by the original Unicode codepoint order. Sorting uses
a stable merge and retains duplicate directory observations. Raw filename-byte
order is not substituted for decoded-string order.

## Original directory behavior

The HIA root calls the existing owned open, fstat, getdents64, stat/lstat and
close effects, and actual native filesystem codec role 12. It introduces no
new business logic in assembly.

The original opendir flags are O_RDONLY, O_NONBLOCK, O_CLOEXEC and O_DIRECTORY.
The buffer size uses the actual directory st_blksize, converted to size_t and
clamped to 32 KiB through 1 MiB. The root retains the already observed prefix
when reading the directory fails. It does not retry open, fstat, readdir,
DirEntry stat or close on EINTR.

The card selector observes is_dir for every non-dot entry before filtering.
Known directory types require no stat. Known symlinks are followed. An unknown
type first uses lstat; a symlink result causes a following stat. If that initial
unknown-type symlink probe returns ENOENT, CPython treats is_symlink as false,
then calls lstat again to obtain the uncached stat. The second result is used
directly. This distinction was found by executing the actual original C
implementation, and the initial native failure is retained.

After the complete directory iterator is closed, the card selector checks
each matching device with lstat in the original enumeration order. Sorting
happens after these observations. Missing targets, dangling final symlinks,
entry errors and directory-close errors follow the original glob behavior.

## Qualification

The actual filesystem gate executes the unmodified installed CPython glob and
the production HIA carrier with all fixed native module entries. Both UTF-8
and ASCII filesystem startups are compared. Its 156 cases cover all eight
patterns, real directories/files/symlinks, invalid filename bytes, all allowed
single-byte names, supplementary Unicode, thousands of entries, path aliases,
permission failures, redundant trailing separators, and complete paths through
16,777,217 bytes. Both raw names and complete decoded names match. Another
76 malformed request cases preserve the poisoned-context and descriptor
lifecycle checks.

The fault gate runs the unchanged installed CPython 3.14.4 and glibc 2.43.
A qualification-only ptrace observer supplies this child with scripted raw
syscall results. The actual original opendir, readdir, DirEntry, glob and
sorting implementations continue executing. No production interposition is
used. Authoritative syscall entry/exit information and the child's current
address space are observed explicitly.

All 266 cases pass, including intermediate EINTR and other errors, the complete
previously yielded prefix, glibc allocation boundaries, all relevant directory
types, repeated unknown-type lstat, changing second observations, dangling
device paths, duplicate entries and both filesystem codecs. All original
syscall order, flags, buffer lengths, paths and returns match. The gate executes
8,428 native root calls and 5,580 actual native codec calls, exercises 668
workspace/output growth events, and independently replays all 14,008 complete
input, output and workspace buffers with their guard regions.

## Reproducible native build

Run authoring/host_inspection/build_python_glob_native.py with --runtime,
--hepta and --output. It normally reproduces the complete original observation
and locale sources, compiles their 17 modules and the new glob module, and
builds the original five mechanical boundaries. It emits the 17 fixed entries
needed by HOBLCF02/192, including the new root.

Compiler d3e2c90173cf733e42b299d0c4274df4b593a12f and its original limits
remain unchanged. The glob module has 22 functions, 359 blocks and 1,435
operations. Development authors and original reference tests are not production
fallbacks. Arbitrary locale resolution, the complete hardware/network result,
native remote deployment and actual public Host acceptance remain separate
integration gates.
