// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

// Keep the indirect call inside a counted, separately inspectable loop.
// A register-only compiler barrier on each return prevents count folding.
extern "C" __attribute__((noinline)) u invokeBlock(
    Batch fn, u* const* p, u* out, wide n, u count) {
  u completed=0;
  for (u i=0;i<count;i++) {
    fn(p[0],p[1],p[2],p[3],p[4],p[5],out,n);
    ++completed;
    asm volatile("" : "+r"(completed) : : "memory");
  }
  return completed;
}

static volatile u visits;
static void probeCount(const u*,const u*,const u*,const u*,const u*,const u*,u*,wide) {
  visits+=1;
}
static void testCount() {
  u* dummy[6]{};
  for (auto count:{0u,1u,64u}) {
    visits=0;
    const auto actual=invokeBlock(probeCount,dummy,nullptr,0,count);
    if (actual!=count || visits!=count) std::abort();
  }
}
