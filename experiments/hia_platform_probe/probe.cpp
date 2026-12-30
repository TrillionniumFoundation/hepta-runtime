// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Host-only ABI probe for five fixed HIA fixtures. No runtime input.
#include <cstdint>
#include <cstdio>
#include <cstdlib>

using word = std::uint32_t;
extern "C" {
word flow_mix(word,word);
word flow_exchange(word,word,word);
word flow_logic(word,word,word,word,word,word);
word flow_saturate(word,word);
word z(word,word);
}

namespace {
word state=0x32cd73abu;
word draw() {
  state ^= state<<13;
  state ^= state>>17;
  state ^= state<<5;
  return state;
}

constexpr word edges[]={0u,1u,2u,31u,32u,0x7fffffffu,0x80000000u,0xffffffffu};
word checksum=0;
void compare(word index,word which,word got,word wanted) {
  if (got!=wanted) {
    std::fprintf(stderr,"case %u function %u got %u wanted %u\n",index,which,got,wanted);
    std::exit(1);
  }
  checksum=checksum*65599u+got;
}
}

int main() {
  for (word i=0;i<65536;i++) {
    word a=draw(), b=draw(), c=draw(), d=draw(), e=draw(), f=draw();
    if (i<2048) {
      a=edges[(i>>5)&7];
      b=edges[i>>8];
      c=i&31;
    }
    if (i>=2048 && (i&7)==0) b=a;
    if (i>=2048 && (i&7)==1) c=b;

    compare(i,0,flow_mix(a,b),a<b?a*b:(b^a));
    compare(i,1,flow_exchange(a,b,c),(c&1)?b:a);
    const word flags=(d&~c)|e;
    const word altered=flags^f;
    const word product=(a+b)*altered;
    const word special=a==b ? product-d : flags;
    const word normal=b!=c ? product : altered;
    const bool left=c<d, both=(left || d<=e) && e>f && f>=a;
    compare(i,2,flow_logic(a,b,c,d,e,f),both?special:(left?normal:special));
    const std::uint64_t sum=static_cast<std::uint64_t>(a)+b;
    compare(i,3,flow_saturate(a,b),sum>0xffffffffu ? 0xffffffffu : static_cast<word>(sum));
    compare(i,4,z(a,b),a*65537u+b);
  }
  std::printf("cases=65536 calls=327680 checksum=%08x\n",checksum);
  return 0;
}
