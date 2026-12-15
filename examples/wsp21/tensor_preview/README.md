# Native F32 checkpoint preview

This example extends the private 64-byte controller preview with a direct HIA
guard for the **actual 2,379-F32 source adapter**. It validates a proposed image,
previews it in an exclusively owned in-process copy, and reverses the same
exchange on ordinary completion or a body exception. The checkpoint on disk is
opened for reading only. Neither this example nor its qualification starts
training, model serving, or trading.

The source is pinned by SHA-256:

`94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`

`PROFILE.json` contains its tensor layout and identities, not its weight values.
The file has 9,988 bytes: an eight-byte header length, 464 literal JSON header bytes
and a 9,516-byte F32 payload. The parser requires that exact header, complete
contiguous coverage, the original dtype and each original shape.

| Tensor | Shape | F32 words | Payload byte interval |
| --- | --- | ---: | --- |
| `model.act_head.2.A` | `[1,64]` | 64 | `[0,256)` |
| `model.act_head.2.B` | `[2,1]` | 2 | `[256,264)` |
| `model.scorer.1.A` | `[2,768]` | 1,536 | `[264,6408)` |
| `model.scorer.1.B` | `[4,2]` | 8 | `[6408,6440)` |
| `model.scorer.3.A` | `[1,768]` | 768 | `[6440,9512)` |
| `model.scorer.3.B` | `[1,1]` | 1 | `[9512,9516)` |

The adapter's ACT/ESCALATE head is not a Call/Put head. This module does not infer
the functional meaning of those weights, perform a causal circuit diagnosis, or
turn a successful byte preview into evidence of improved NDU.

## Native contract

The exported HIA function is:

```text
w21_f32_swap(expected: readbuf, candidate: readbuf,
             allowed: readbuf, current: mutbuf) -> u32
```

The **foreign ABI** takes four pointer/byte-length pairs and returns a packed
**64-bit** value. The Python loader declares `ctypes.c_uint64`, preserving ABI
errors in the upper 32 bits. Zero is success. Nonzero high bits are a borrowed
buffer ABI rejection; otherwise the native function reports:

| Low return value | Rejection |
| ---: | --- |
| 1 | Unequal, zero, non-four-byte or excessive parameter extents; wrong mask length |
| 2 | A permission byte other than zero or one |
| 3 | A NaN or infinity in expected, candidate or current |
| 4 | Any current word differs bit-for-bit from expected |
| 5 | Any changed word has no permission |

Each parameter buffer has a nonzero extent divisible by four and at most 1 MiB.
The mask has exactly one byte per F32 word. HIA reads little-endian IEEE binary32
words and checks the exponent bits, so signed zero and subnormal values remain
valid; a signed-zero bit change still requires permission. It validates **every
coordinate before the first write**, then copies the candidate bytes. Late errors
therefore leave the complete mutable image unchanged.

This is a compare-source-then-copy operation under exclusive ownership, not a
hardware atomic CAS across the image. Borrowed pointers must remain live and their
contents must not be changed by other callers during the synchronous call. The
Python wrapper rejects overlap, wrong dtypes, unaligned F32 addresses,
noncontiguous buffers and a read-only output. These checks do not make arbitrary
foreign pointers or an externally mutated shared buffer safe.

## Host responsibilities and recovery

Python validates the safetensors header, shape/extent profile, source and candidate
hashes, and an explicit `tensor name -> flat row-major index list` permission map.
The mask is never inferred from the candidate's differences. HIA implements the
elementwise finite checks, permission checks, exact source match and copying. The
independent Python oracle is used by qualification only.

`Preview` owns the mutable image and exposes immutable byte snapshots. Its instance
lock prevents concurrent or nested transactions. Before entering, it authenticates
the disk source and private baseline. It includes the FFI call itself in the
recovery boundary: if cancellation hides a successful native return, the exact
candidate digest still triggers reversal. On exit it exchanges candidate for
source using HIA, verifies the recovered private digest and authenticates the disk
source again. A body exception is propagated after recovery. If an unexpected
private mutation matches neither source nor candidate, or the disk source changes,
it invalidates the instance and reports failure. It does not overwrite unknown
private state or another writer's disk change.

```python
from pathlib import Path
from hashlib import sha256
from examples.wsp21.tensor_preview.preview import Preview

candidate = Path('/private/candidate.safetensors').read_bytes()
preview = Preview('/private/source_adapter.safetensors')
with preview.apply(candidate,
                   candidate_sha256=sha256(candidate).hexdigest(),
                   selection={'model.scorer.3.A': list(range(768))}):
    immutable_candidate_image = preview.snapshot()
    # A separate offline evaluator can consume this immutable snapshot.
# The private image is back at the pinned source, including on body exceptions.
```

There is no durable adoption journal, crash recovery, live-model activation,
cross-process atomicity, norm-budget admission, or continuous monitoring of the
source between its before/after hash checks. A process crash discards only its
private copy. Python private fields are not a sandbox against arbitrary code in
the same process. An AI agent still needs a separately authorized, independently
validated rollout protocol to deploy a candidate.

## Direct HIA build

The toolchain is pinned to Hepta commit
`4eb5d1242f49745f5bceb2134e2db5f189952478`.
`kernel.author` is converted to Core v8 assembly by the small local `author.py`.
The build rejects a changed compiler checkout and a generated source differing
from the checked-in assembly. It emits an object directly from HIA machine code
and invokes the system linker only to make that object loadable. It does not
generate C or Rust, call an interpreter, or fall back to Python.

From the Runtime repository root:

```sh
python -B -m examples.wsp21.tensor_preview.build /path/to/pinned/Hepta
python -B -m examples.wsp21.tensor_preview.qualify \
  --source /private/source_adapter.safetensors \
  --direct /private/r18_reproduced_direct_m4_r128.safetensors \
  --ce /private/r18_reproduced_ce_r128_s67.safetensors
```

This requires Python, NumPy, the pinned compiler sources, and a system C linker on
the qualified x86-64 platform. It changes only this example's directory; the
frozen WSP20 controller and its protocol lock remain untouched. It does not build
or qualify the Runtime Rust service.

`build.py` performs two independent emissions and links and requires equal object,
machine-text and shared-object digests. `target/build.json` retains both builds,
the compiler's exact claims, source/profile hashes, platform and explicit linker
command. Binary artifacts are reproducible local outputs and are ignored by Git.
The loader verifies their recorded hashes and loads a private snapshot of the
verified shared object, avoiding stale `dlopen` path caches.

The observed repeated digests are:

| Artifact | SHA-256 |
| --- | --- |
| Core v8 source | `0a913ee7c056263984ed5c56345d71923baff699e17b13c2351448ece850fc09` |
| Direct object | `333dfc889fe749f2b517d724ed05b44ebbf1e5ac798e7a8084e20ff907b4f8f7` |
| Machine text | `ce38cff015dce251158b40ad6f52ca4ed5d08841e8d70221eb38eda54cbb9201` |
| Shared library | `6c0eea07457ffdb1fa1555f70e8cf42d07f833b7b852d0682cc21c56ae204700` |

Compiler metadata retains its conservative unproved/self-hosting flags. These
tests provide finite execution evidence, not a proof of backend refinement,
whole-language soundness or a self-hosted compiler.

## Recorded qualification

`qualification.json` binds the executable sources and native artifacts. All 13
test categories passed. They cover 240 deterministic comparisons against a
separate `struct.unpack('<f')`/`math.isfinite` byte oracle; IEEE finite boundaries;
late NaN/Inf, stale source, unauthorized changes and invalid mask values; the
maximum legal 1 MiB image; invalid extents; a real high-32-bit ABI failure
(`4294967296`); host buffer guards; ordinary and exception recovery; concurrent
entry; source changes; unknown private state; and cancellation immediately after
the real native forward copy, before its return reaches the caller.

Both actual candidates use the explicit `model.scorer.3.A` mask (768 allowed words,
1,611 protected words), preserve the literal header, and are independently read
back and reversed to the full source digest:

| Reproduced candidate | SHA-256 | Changed F32 words | Private restore |
| --- | --- | ---: | --- |
| `direct_m4_r128` | `e877c10853c07dd75aaa77b904c0ea2dc5a820ae6451aafaa29654dfba8c4dc4` | 677 | Passed |
| `ce_r128_s67` | `37e42e43330040a590598fff9ce530e1404496fdce584e559561b9ee7a8ce273` | 676 | Passed |

For each candidate, bit-difference and numeric F32-difference counts are equal;
neither has a signed-zero-only difference. These are R18 candidates reproduced
by the separate neuron audit, not novel methods or new held-out return results.
That audit reports both candidates exceed the production norm bound. The
qualification explicitly records `production_eligible=false`; passing this
preview is **only** a parameter-integrity result. No private checkpoint or tensor
values are included in this directory.
