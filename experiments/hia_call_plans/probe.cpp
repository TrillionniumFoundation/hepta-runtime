// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Independent fixed-domain driver. No input files or arguments.
#include <cstdint>
#include <cstdio>

using U=std::uint32_t;
extern "C" U score(U,U,U);
extern "C" U combine(U,U,U,U,U,U);
extern "C" U weight(U,U);

int main() {
  constexpr U edges[]={0,1,2,3,31,0x7fffffff,0x80000000,0xffffffff};
  for (unsigned group=0;group<3;++group) {
    U state=0xd61f348a, hash=0;
    for (U i=0;i<65536;++i) {
      U v[6]={};
      const unsigned count=group==0?3:group==1?6:2;
      for (unsigned j=0;j<count;++j) {
        state=1664525u*state+1013904223u;
        v[j]=state;
      }
      if (i<64) {v[0]=edges[i%8];v[1]=edges[i>>3];}
      else if ((i&3u)==0) v[1]=v[0];
      const U a=v[0], b=v[1], c=v[2], d=v[3], e=v[4], f=v[5], s=a+b;
      U got, wanted;
      if (group==0) {
        got=score(a,b,c);
        wanted=s*(5u*s+2u*c);
      } else if (group==1) {
        got=combine(a,b,c,d,e,f);
        wanted=2u*(a-b)*(c-d)*(e-f)+1u;
      } else {
        got=weight(a,b);
        wanted=a*b;
      }
      if (got!=wanted) return 1;
      hash=hash*65599u+got;
      if (i==2047) std::printf("%u\n",hash);
    }
  }
}
