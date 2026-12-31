// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Fixed trusted probes only. No file arguments or runtime requests.
#include <cstdint>
#include <cstdio>
using U=std::uint32_t;

extern "C" U flow_mix(U,U);
extern "C" U flow_exchange(U,U,U);
extern "C" U flow_logic(U,U,U,U,U,U);
extern "C" U flow_saturate(U,U);
extern "C" U z(U,U);

int main() {
  const U edges[]={0u,1u,2u,31u,65535u,0x7fffffffu,0x80000000u,0xffffffffu};
  U rng=0x4b27c61du, digest[5]={};
  for (U i=0;i<131072;i++) {
    U v[6];
    for (unsigned j=0;j<6;j++) {
      rng=rng*1664525u+1013904223u;
      v[j]=rng;
    }
    if (i<4096) {
      for (unsigned j=0;j<4;j++) v[j]=edges[(i>>(3*j))&7u];
      v[4]=edges[(i+3)&7u];
      v[5]=edges[(i>>4)&7u];
    } else {
      if ((i&7u)==0) v[1]=v[0];
      if ((i&7u)==1) v[2]=v[1];
      if ((i&7u)==2) v[5]=v[4];
    }
    const U a=v[0],b=v[1],c=v[2],d=v[3],e=v[4],f=v[5];
    const U mask=(d&~c)|e,t=mask^f,p=(a+b)*t;
    const U yes=b!=c?p:t,no=a==b?p-d:mask;
    const U got[]={flow_mix(a,b),flow_exchange(a,b,c),flow_logic(a,b,c,d,e,f),
                   flow_saturate(a,b),z(a,b)};
    const U want[]={a<b?a*b:a^b,c&1u?b:a,c<d&&(e<=f||f<a)?yes:no,
                    a>0xffffffffu-b?0xffffffffu:a+b,a*65537u+b};
    for (unsigned j=0;j<5;j++) {
      if (got[j]!=want[j]) return 1;
      digest[j]=digest[j]*65599u+got[j];
    }
  }
  for (U x:digest) std::printf("%u\n",x);
}
