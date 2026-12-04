#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static void delay(long ms){struct timespec t={ms/1000,(ms%1000)*1000000};while(nanosleep(&t,&t)&&errno==EINTR){}}
static int all(int fd,const void *b,size_t n){const char *p=b;while(n){ssize_t x=write(fd,p,n);if(x<0&&errno==EINTR)continue;if(x<=0)return -1;p+=x;n-=x;}return 0;}
int main(int argc,char **argv){
 if(argc<2)return 91;
 if(!strcmp(argv[1],"wide")){
  size_t n=strtoull(argv[2],0,10),at=0;unsigned char a[4096],b[4096];
  while(at<n){size_t k=n-at;if(k>sizeof a)k=sizeof a;for(size_t i=0;i<k;i++){a[i]=(unsigned char)((at+i)%251);b[i]=(unsigned char)(255-(at+i)%251);}if(all(1,a,k)||all(2,b,k))return 92;at+=k;}return 0;
 }
 if(!strcmp(argv[1],"stdin")){unsigned char b[8192];for(;;){ssize_t n=read(0,b,sizeof b);if(n<0&&errno==EINTR)continue;if(n<0)return errno;if(!n)return 0;if(all(1,b,n))return 93;}}
 if(!strcmp(argv[1],"sleep")){all(1,"before-out",10);all(2,"before-err",10);delay(strtol(argv[2],0,10));all(1,"after-out",9);return 0;}
 if(!strcmp(argv[1],"closed")){close(1);close(2);delay(strtol(argv[2],0,10));return 0;}
 if(!strcmp(argv[1],"signal")){raise(atoi(argv[2]));return 94;}
 if(!strcmp(argv[1],"env")){char *s=getenv(argv[2]);if(!s)s="<absent>";all(1,s,strlen(s));return 0;}
 if(!strcmp(argv[1],"args")){for(int i=2;i<argc;i++){uint64_t n=strlen(argv[i]);all(1,&n,8);all(1,argv[i],n);}return 0;}
 if(!strcmp(argv[1],"fd")){int fd=atoi(argv[2]);errno=0;int r=fcntl(fd,F_GETFD);if(r<0&&errno==EBADF)all(1,"closed",6);else all(1,"open",4);return 0;}
 if(!strcmp(argv[1],"desc")){all(1,"parent",6);pid_t p=fork();if(p<0)return 95;if(!p){delay(300);_exit(0);}return 0;}
 return 96;
}
