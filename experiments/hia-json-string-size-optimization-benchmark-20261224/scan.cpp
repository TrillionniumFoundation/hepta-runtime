#include <cstdint>
extern "C" uint64_t json_string_size(const uint8_t* p,uint64_t n){
 uint32_t sum=2;
 for(uint64_t i=0;i<n;i++){uint8_t b=p[i];bool short_escape=b==8||b==9||b==10||b==12||b==13||b==34||b==92;
 sum+=short_escape?2u:(b<32?6u:1u);}
 return sum;
}
