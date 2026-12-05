
#undef getenv
static uint64_t read64(const unsigned char *p){uint64_t v;memcpy(&v,p,8);return v;}
static void write64(unsigned char *p,uint64_t v){memcpy(p,&v,8);}
static uint64_t error_identity(PyStatus s){
 if(!s.err_msg)return 0;
 if(!s.func)return 10;
 if(!strcmp(s.func,"config_init_hash_seed"))return 1;
 if(!strcmp(s.func,"config_read_gil"))return strstr(s.err_msg,"Disabling the GIL")==s.err_msg?2:3;
 if(!strcmp(s.func,"config_init_import_time"))return 4;
 if(!strcmp(s.func,"config_init_tracemalloc"))return 5;
 if(!strcmp(s.func,"config_init_int_max_str_digits"))return 6;
 if(!strcmp(s.func,"config_init_cpu_count"))return 7;
 if(!strcmp(s.func,"config_init_thread_inherit_context"))return 8;
 if(!strcmp(s.func,"config_init_context_aware_warnings"))return 9;
 abort();
}
uint64_t startup_options_original(const unsigned char *input,uint64_t input_len,unsigned char *output,uint64_t output_len){
 if(input_len<64 || read64(input+16)>SIZE_MAX/sizeof(char *))return 0xffffffffU;
 size_t count=(size_t)read64(input+16),at=64;original_env=calloc(count?count:1,sizeof(char*));if(!original_env)abort();original_env_count=count;
 for(size_t i=0;i<count;i++){
  if(at>input_len || input_len-at<8)abort();size_t n=(size_t)read64(input+at);at+=8;if(n>input_len-at)abort();
  original_env[i]=malloc(n+1);if(!original_env[i])abort();memcpy(original_env[i],input+at,n);original_env[i][n]=0;at+=n;
 }
 if(at!=input_len)abort();
 PyConfig c={.use_environment=1,.use_hash_seed=0,.hash_seed=0,.import_time=0,.tracemalloc=0,.int_max_str_digits=4300,.cpu_count=-1,.thread_inherit_context=0,.context_aware_warnings=0,.use_frozen_modules=1};
 PyStatus status=config_init_hash_seed(&c);
 if(!_PyStatus_EXCEPTION(status)){const char *env=config_get_env(&c,"PYTHON_GIL");if(env)status=config_read_gil(&c,strlen(env),(unsigned char)*env);}
 if(!_PyStatus_EXCEPTION(status))status=config_init_import_time(&c);
 if(!_PyStatus_EXCEPTION(status))status=config_init_tracemalloc(&c);
 if(!_PyStatus_EXCEPTION(status))status=config_init_int_max_str_digits(&c);
 if(!_PyStatus_EXCEPTION(status))status=config_init_cpu_count(&c);
 if(!_PyStatus_EXCEPTION(status))status=config_init_thread_inherit_context(&c);
 if(!_PyStatus_EXCEPTION(status))status=config_init_context_aware_warnings(&c);
 if(!_PyStatus_EXCEPTION(status))status=config_init_import(&c,1);
 char error[1024];size_t n=0;uint64_t error_id=error_identity(status);
 if(error_id){
  int value=snprintf(error,sizeof(error),"Fatal Python error: %s%s%s\nPython runtime state: preinitialized\n\n",status.func?status.func:"",status.func?": ":"",status.err_msg);
  if(value<0||(size_t)value>=sizeof(error))abort();n=(size_t)value;
 }
 for(size_t i=0;i<count;i++)free(original_env[i]);free(original_env);original_env=NULL;original_env_count=0;
 if(output_len<128+n)return 0xfffffffeU;
 memcpy(output,"HOBSOR01",8);write64(output+8,error_id?1:0);write64(output+16,(uint64_t)c.int_max_str_digits);write64(output+24,(uint64_t)c.use_hash_seed);
 write64(output+32,c.hash_seed);write64(output+40,(uint64_t)(int64_t)c.cpu_count);write64(output+48,(uint64_t)c.import_time);write64(output+56,(uint64_t)c.tracemalloc);
 write64(output+64,(uint64_t)c.thread_inherit_context);write64(output+72,(uint64_t)c.context_aware_warnings);write64(output+80,1);write64(output+88,(uint64_t)c.use_frozen_modules);
 write64(output+96,error_id);write64(output+104,n);write64(output+112,0);write64(output+120,0);if(n)memcpy(output+128,error,n);return 128+n;
}
