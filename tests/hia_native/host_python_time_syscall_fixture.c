/* Qualification-only mechanical interposer. Never linked into a production image. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <poll.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
static int mode, failures, failed, fault;
static uint64_t clocks[64], records[1024][8];
static size_t clock_count, clock_index, record_count;
static void record(uint64_t op,uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g) {
    if (record_count>=1024) { fault=1; return; }
    uint64_t row[8]={op,a,b,c,d,e,f,g};
    memcpy(records[record_count++],row,sizeof row);
}
void hia_qual_begin(int selected,int count,const uint64_t *values,size_t length) {
    mode=0;failures=count;failed=0;fault=0;clock_index=0;record_count=0;
    if(length>64) { fault=1;return; }
    memcpy(clocks,values,length*sizeof(uint64_t));clock_count=length;mode=selected;
}
int hia_qual_end(void) { mode=0;return fault; }
size_t hia_qual_records(uint64_t *out,size_t capacity) {
    if(capacity<record_count*8) return 0;
    memcpy(out,records,record_count*8*sizeof(uint64_t));return record_count;
}
int clock_gettime(clockid_t id,struct timespec *out) {
    if(mode&&id==CLOCK_MONOTONIC) {
        if(clock_index>=clock_count) { fault=1;errno=EIO;return -1; }
        uint64_t n=clocks[clock_index++];
        out->tv_sec=(time_t)(n/1000000000);out->tv_nsec=(long)(n%1000000000);
        record(31,n,0,0,0,0,0,0);return 0;
    }
    return (int)syscall(SYS_clock_gettime,id,out);
}
int poll(struct pollfd *fds,nfds_t count,int milliseconds) {
    if(mode==1) {
        int error=failed++<failures?EINTR:0;
        for(nfds_t i=0;i<count;i++)fds[i].revents=0;
        record(32,(uint64_t)(int64_t)milliseconds,count,0,0,0,0,(uint64_t)error);
        if(error) { errno=error;return -1; }
        return 0;
    }
    return (int)syscall(SYS_poll,fds,count,milliseconds);
}
int clock_nanosleep(clockid_t id,int flags,const struct timespec *request,struct timespec *remain) {
    if(mode==2) {
        int error=failed++<failures?EINTR:0;
        record(40,(uint64_t)id,(uint64_t)flags,(uint64_t)request->tv_sec,
               (uint64_t)request->tv_nsec,(uint64_t)(remain!=NULL),0,(uint64_t)error);
        return error;
    }
    int result=(int)syscall(SYS_clock_nanosleep,id,flags,request,remain);
    return result<0?errno:0;
}
