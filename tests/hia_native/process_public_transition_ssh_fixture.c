/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification-only SSH transport. Copies complete inputs and pre-supplied
 * byte responses. It never executes the remote command or implements Jobctl. */
#define _GNU_SOURCE
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
static void all(int fd,const void *vp,size_t n){const char *p=vp;while(n){ssize_t k=write(fd,p,n);if(k<0&&errno==EINTR)continue;if(k<=0)_exit(231);p+=k;n-=(size_t)k;}}
static void path(char *out,const char *root,const char *name){if(snprintf(out,PATH_MAX,"%s/%s",root,name)>=PATH_MAX)_exit(232);}
static void copy(int in,int out){char b[65536];for(;;){ssize_t n=read(in,b,sizeof b);if(n<0&&errno==EINTR)continue;if(n<0)_exit(233);if(!n)return;all(out,b,(size_t)n);}}
static void copyfile(const char *from,const char *to){int a=open(from,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(a<0)return;struct stat st;if(fstat(a,&st)||!S_ISREG(st.st_mode)){close(a);return;}int b=open(to,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);if(b<0)_exit(234);copy(a,b);close(a);close(b);}
int main(int argc,char **argv){
 if(argc<3)return 220;
 const char *root=argv[argc-2];char p[PATH_MAX],q[PATH_MAX],name[128],state[PATH_MAX]={0};
 if(root[0]!='/')return 221;
 path(p,root,"fixture.marker");struct stat st;if(lstat(p,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid())return 222;
 path(p,root,"counter");int fd=open(p,O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0||flock(fd,LOCK_EX))return 223;
 unsigned long long count=0;if(pread(fd,&count,sizeof count,0)<0)return 224;count++;if(pwrite(fd,&count,sizeof count,0)!=(ssize_t)sizeof count)return 225;flock(fd,LOCK_UN);close(fd);
 snprintf(name,sizeof name,"%03llu.argv",count);path(p,root,name);fd=open(p,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);if(fd<0)return 226;
 for(int i=0;i<argc;i++){all(fd,argv[i],strlen(argv[i])+1);}
 close(fd);
 path(p,root,"state-path");fd=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd>=0){ssize_t n=read(fd,state,sizeof state-1);close(fd);if(n<=0)return 227;state[n]=0;}
 if(state[0]){path(p,state,"audit/events.jsonl");snprintf(name,sizeof name,"%03llu.audit-before",count);path(q,root,name);copyfile(p,q);}
 snprintf(name,sizeof name,"%03llu.stdin",count);path(p,root,name);fd=open(p,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);if(fd<0)return 228;copy(STDIN_FILENO,fd);close(fd);
 snprintf(name,sizeof name,"%03llu.hold",count);path(p,root,name);
 if(access(p,F_OK)==0){
  snprintf(name,sizeof name,"%03llu.entered",count);path(p,root,name);fd=open(p,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);if(fd<0)return 238;close(fd);
  snprintf(name,sizeof name,"%03llu.release",count);path(p,root,name);unsigned loops=0;struct timespec pause={0,1000000};
  while(access(p,F_OK)!=0){if(loops++>=10000)return 239;nanosleep(&pause,0);}
 }
 snprintf(name,sizeof name,"%03llu.fault-record",count);path(p,root,name);fd=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
 if(fd>=0){char id[256]={0};ssize_t n=read(fd,id,sizeof id-1);close(fd);if(n<=0||strchr(id,'/'))return 235;char rel[512];snprintf(rel,sizeof rel,"jobs/%s.json",id);path(p,state,rel);snprintf(rel,sizeof rel,"jobs/%s.held",id);path(q,state,rel);if(rename(p,q)||mkdir(p,0700))return 236;}
 snprintf(name,sizeof name,"%03llu.fault-audit",count);path(p,root,name);
 if(access(p,F_OK)==0){path(p,state,"audit/events.jsonl");path(q,state,"audit/events.held");if(rename(p,q)||mkdir(p,0700))return 237;}
 snprintf(name,sizeof name,"%03llu.reply",count);path(p,root,name);fd=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd>=0){copy(fd,STDOUT_FILENO);close(fd);}
 snprintf(name,sizeof name,"%03llu.stderr",count);path(p,root,name);fd=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd>=0){copy(fd,STDERR_FILENO);close(fd);}
 snprintf(name,sizeof name,"%03llu.exit",count);path(p,root,name);fd=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);char code[32]={0};if(fd>=0){ssize_t n=read(fd,code,sizeof code-1);if(n<0)return 229;close(fd);}
 return atoi(code);
}
