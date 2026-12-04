/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Qualification-only service-manager executable; never part of production. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static void all(int fd,const void *p,size_t n){const unsigned char *s=p;while(n){ssize_t r=write(fd,s,n);if(r<0&&errno==EINTR)continue;if(r<=0)_exit(119);s+=r;n-=r;}}
static void field(int fd,const char *p){uint64_t n=strlen(p);all(fd,&n,8);all(fd,p,n);}
static void stream(const char *p,int out){if(!p)return;int fd=open(p,O_RDONLY|O_CLOEXEC);if(fd<0)_exit(120);char b[65536];for(;;){ssize_t n=read(fd,b,sizeof(b));if(n<0&&errno==EINTR)continue;if(n<0)_exit(121);if(!n)break;all(out,b,n);}close(fd);}
int main(int argc,char **argv){
 int user=argc>1&&!strcmp(argv[1],"--user");
 const char *marker=getenv("SC_LOG");int fd=open(marker,O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC,0600);if(fd<0)return 122;
 uint64_t n=argc;all(fd,&n,8);for(int i=0;i<argc;i++)field(fd,argv[i]);
 n=0;while(environ[n])n++;all(fd,&n,8);for(uint64_t i=0;i<n;i++)field(fd,environ[i]);close(fd);
 const char *delay=getenv(user?"SC_USER_DELAY_NS":"SC_SYSTEM_DELAY_NS");
 if(delay){uint64_t v=strtoull(delay,0,10);struct timespec t={(time_t)(v/1000000000),(long)(v%1000000000)};while(nanosleep(&t,&t)<0&&errno==EINTR){}}
 stream(getenv(user?"SC_USER_STDOUT":"SC_SYSTEM_STDOUT"),1);
 stream(getenv(user?"SC_USER_STDERR":"SC_SYSTEM_STDERR"),2);
 const char *code=getenv(user?"SC_USER_EXIT":"SC_SYSTEM_EXIT");int value=code?atoi(code):0;
 if(value<0){raise(-value);return 123;}return value&255;
}
