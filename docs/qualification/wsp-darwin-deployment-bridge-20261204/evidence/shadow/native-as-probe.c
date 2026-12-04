#include <mach/mach.h>
#include <sys/resource.h>
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
int main(void) {
 struct mach_task_basic_info info={0};
 mach_msg_type_number_t count=MACH_TASK_BASIC_INFO_COUNT;
 kern_return_t kr=task_info(mach_task_self(),MACH_TASK_BASIC_INFO,(task_info_t)&info,&count);
 struct rlimit old={0}, cap={768ULL*1024*1024,768ULL*1024*1024};
 int oldrc=getrlimit(RLIMIT_AS,&old);
 errno=0;
 int rc=setrlimit(RLIMIT_AS,&cap), err=errno;
 printf("{\"mach_rc\":%d,\"virtual_bytes\":%llu,\"resident_bytes\":%llu,\"before_rc\":%d,\"before_soft\":%llu,\"before_hard\":%llu,\"requested\":%llu,\"set_rc\":%d,\"errno\":%d,\"nano_zone\":\"%s\"}\n",kr,(unsigned long long)info.virtual_size,(unsigned long long)info.resident_size,oldrc,(unsigned long long)old.rlim_cur,(unsigned long long)old.rlim_max,(unsigned long long)cap.rlim_cur,rc,err,getenv("MallocNanoZone")?getenv("MallocNanoZone"):"default");
 return 0;
}
