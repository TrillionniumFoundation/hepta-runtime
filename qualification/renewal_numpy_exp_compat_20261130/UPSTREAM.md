# Pinned numerical sources and attribution

The mathematical constants and operation order were studied from these
primary sources, retrieved without evaluating any original model input:

* NumPy v2.3.5, commit `c3d60fc8393f3ca3306b8ce8b6453d43737e3d90`.
* `numpy/_core/src/umath/loops_exponent_log.dispatch.c.src`,51784bytes,
  SHA256 `01320349e7e80c9bfd8e0e4fd0f24599b95da0bcf94f991e9989b97b2e7e7059`.
* `numpy/_core/meson.build`,42869bytes,
  SHA256 `b470d6ad9d0eeb7419049458973d468356ae3fae42050b3fd66bb703a700efc1`.
* Its SVML gitlink points to `numpy/SVML` commit
  `3a713b13018325451c1b939d3914ceff5ec68e19`.
* `linux/avx512/svml_z0_exp_d_ha.s`,25203bytes,
  SHA256 `fd6538e25d5f689e34e35b136d3bda0d09b78142e468e15e6b895a889f5b0b60`.
  The 1280-byte vector constant block has SHA256
  `7999e20bcedd1afcef28539944beda63d3dc52637276d0564e6e5f8f78e7274b`.

The Rust integer reduction, checks, wire format and reference generator are
new source. Numerical constants retain the exact stored binary64 words,
including the low part of the lookup table. Source compatibility requires
the stated instruction semantics; it is not an attribution-free or generic
replacement for arbitrary exp implementations.

The consulted NumPy/SVML repository's root LICENSE is BSD-3-Clause, with
NumPy Developers copyright2005–2021. Its complete notice is retained in
NUMPY_SVML_LICENSE.txt. The individual assembly header attributes
copyright1996–2023 to Intel Corporation, labels the material confidential,
and refers to the express license under which it was supplied. We preserve
that provenance observation and do not infer a separate permission to
redistribute the assembly from the repository-level notice. No original
assembly body, linked SVML object, or Intel runtime is vendored in this
crate. The consulted assembly remains a versioned external source reference.

This crate exposes a bounded research arithmetic mode. It does not claim
endorsement from NumPy or Intel, universal equivalence to installed NumPy,
or authority to alter the already qualified Runtime numerical profile.
