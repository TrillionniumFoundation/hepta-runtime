// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_RUNTIME_BORROWED_BYTES_CARRIER_H
#define HIA_RUNTIME_BORROWED_BYTES_CARRIER_H
#include <stdint.h>
/* Full return register is checked by the mechanical caller. */
typedef uint64_t (*hia_runtime_byte_image)(
    const void *,uint64_t,void *,uint64_t,void *,uint64_t);
#endif
