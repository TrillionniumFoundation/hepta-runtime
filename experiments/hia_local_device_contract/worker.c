/* Fixed local ABI adapter. No source, object, executable or symbol can be selected on stdin. */
#include "mix_bytes.h"
#include "probe.h"
#include <stdio.h>
#include <string.h>

enum { LIMIT=256, GUARD=16, FRAME=LIMIT+2*GUARD };
_Static_assert(sizeof(uint32_t)==4 && sizeof(uint64_t)==8,"ABI integers");

int main(int argc, char **argv) {
    if (argc==2 && !strcmp(argv[1],"--probe")) {
        char data[HIA_CAPACITY];
        int n=hia_probe("a74112bed4038c5e",data);
        return n>0 && fwrite(data,1,(size_t)n,stdout)==(size_t)n ? 0 : 1;
    }
    if (argc!=1) return 2;
    uint16_t sizes[2];
    uint32_t words[2];
    uint8_t a[FRAME], b[FRAME], src[FRAME], expect[FRAME];
    if (fread(sizes,2,2,stdin)!=2 || fread(words,4,2,stdin)!=2) return 3;
    uint16_t n=sizes[0], m=sizes[1];
    if (n>LIMIT || m>LIMIT) return 3;
    memset(a,0x5a,FRAME);
    memset(b,0xa5,FRAME);
    if (fread(a+GUARD,1,n,stdin)!=n || fread(b+GUARD,1,m,stdin)!=m ||
        fgetc(stdin)!=EOF || ferror(stdin)) return 3;
    memcpy(src,a,FRAME);
    memcpy(expect,b,FRAME);
    uint32_t sum=words[1];
    for (unsigned i=GUARD; i<(unsigned)GUARD+n && i<(unsigned)GUARD+m; ++i) {
        expect[i]=(uint8_t)(expect[i]+(src[i]^(uint8_t)words[0]));
        sum+=expect[i];
    }
    uint64_t result=mix_bytes(a+GUARD,n,b+GUARD,m,words[0],words[1]);
    if (result!=sum || memcmp(a,src,FRAME) || memcmp(b,expect,FRAME)) return 4;
    if (fwrite(&result,8,1,stdout)!=1 || fwrite(b+GUARD,1,m,stdout)!=m) return 5;
    return 0;
}
