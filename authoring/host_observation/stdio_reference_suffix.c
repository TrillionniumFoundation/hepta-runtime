static uint64_t observe_word(const unsigned char *s,size_t at){uint64_t v;memcpy(&v,s+at,8);return v;}
static void observe_put(unsigned char *o,size_t at,uint64_t v){memcpy(o+at,&v,8);}
static char *observe_copy(const unsigned char *s,size_t n){char *p=malloc(n+1);if(p){memcpy(p,s,n);p[n]=0;}return p;}
static PyObject *observe_utf8(const wchar_t *s){
 PyObject *u=PyUnicode_FromWideChar(s,-1);if(!u)return NULL;
 PyObject *b=PyUnicode_AsEncodedString(u,"utf-8","surrogatepass");Py_DECREF(u);return b;
}
uint64_t stdio_policy_original(const unsigned char *s,uint64_t n,unsigned char *o,uint64_t cap){
 if(n<128 || memcmp(s,"HOBIOQ01",8) || observe_word(s,8)!=1)return 0xffffffffu;
 uint64_t env_bytes=observe_word(s,64),count=observe_word(s,56);
 if(env_bytes>n-128 || count>env_bytes/8)return 0xffffffffu;
 observer_codec=(int)observe_word(s,24);if(observer_codec!=1&&observer_codec!=2)return 0xffffffffu;
 observer_env=calloc(count?count:1,sizeof(char*));if(!observer_env)return 0xfffffffdu;
 observer_env_count=0;size_t at=128;uint64_t answer=0xfffffffdu;
 PyObject *enc=NULL,*err=NULL,*last=NULL;PyConfig config={0};PyPreConfig preconfig={(int)observe_word(s,16)};
 observer_locale=NULL;observer_codeset=NULL;
 for(uint64_t i=0;i<count;i++){
  if(at+8>128+env_bytes)goto done;uint64_t z=observe_word(s,at);at+=8;if(z>128+env_bytes-at)goto done;
  observer_env[i]=observe_copy(s+at,z);if(!observer_env[i])goto done;observer_env_count++;at+=z;
 }
 if(at!=128+env_bytes)goto done;
 uint64_t loclen=observe_word(s,40),codelen=observe_word(s,48),enclen=observe_word(s,80),errlen=observe_word(s,96);
 if(loclen>n-at)goto done;char *loc=observe_copy(s+at,loclen);if(!loc)goto done;at+=loclen;
 if(observe_word(s,32))observer_locale=loc;else free(loc);
 if(codelen>n-at)goto done;observer_codeset=observe_copy(s+at,codelen);if(!observer_codeset)goto done;at+=codelen;
 if(enclen>n-at)goto done;
 if(observe_word(s,72)){char *p=observe_copy(s+at,enclen);if(!p)goto done;config.stdio_encoding=observer_decode_bytes(p,NULL);free(p);if(!config.stdio_encoding)goto done;}
 at+=enclen;if(errlen!=n-at)goto done;
 if(observe_word(s,88)){char *p=observe_copy(s+at,errlen);if(!p)goto done;config.stdio_errors=observer_decode_bytes(p,NULL);free(p);if(!config.stdio_errors)goto done;}
 config.use_environment=(int)observe_word(s,104);
 PyStatus status=config_init_stdio_encoding(&config,&preconfig);if(PyStatus_Exception(status))goto done;
 enc=observe_utf8(config.stdio_encoding);err=observe_utf8(config.stdio_errors);last=observe_utf8(L"backslashreplace");
 if(!enc||!err||!last)goto done;
 uint64_t a=PyBytes_GET_SIZE(enc),b=PyBytes_GET_SIZE(err),c=PyBytes_GET_SIZE(last);
 if(cap<64 || a>cap-64 || b>cap-64-a || c>cap-64-a-b){answer=0xfffffffeu;goto done;}
 memcpy(o,"HOBIOS01",8);observe_put(o,8,0);observe_put(o,16,a);observe_put(o,24,b);observe_put(o,32,c);observe_put(o,40,preconfig.utf8_mode);observe_put(o,48,observer_codec);observe_put(o,56,0);
 memcpy(o+64,PyBytes_AS_STRING(enc),a);memcpy(o+64+a,PyBytes_AS_STRING(err),b);memcpy(o+64+a+b,PyBytes_AS_STRING(last),c);answer=64+a+b+c;
done:
 Py_XDECREF(enc);Py_XDECREF(err);Py_XDECREF(last);
 PyMem_RawFree(config.stdio_encoding);PyMem_RawFree(config.stdio_errors);
 for(size_t i=0;i<observer_env_count;i++)free(observer_env[i]);
 free(observer_env);free(observer_locale);free(observer_codeset);observer_env=NULL;observer_locale=NULL;observer_codeset=NULL;observer_env_count=0;
 return answer;
}
