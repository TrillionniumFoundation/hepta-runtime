// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#if !defined(__aarch64__) && !defined(_M_ARM64)
#error arm64 required
#endif
#if defined(__ANDROID__)
#if __ANDROID_API__ != 24
#error expected Android API 24
#endif
#elif !defined(_WIN32) || !defined(_M_ARM64)
#error android or windows arm64 required
#endif

typedef unsigned char Byte;
extern Byte calc(Byte);
Byte u8_call(Byte x) { return calc(x); }
