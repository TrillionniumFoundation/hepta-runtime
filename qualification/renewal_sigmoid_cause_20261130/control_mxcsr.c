/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Read-only manufactured-control helper; never changes floating-point modes.
 */
#include <xmmintrin.h>
unsigned int hepta_read_mxcsr(void) { return _mm_getcsr(); }
