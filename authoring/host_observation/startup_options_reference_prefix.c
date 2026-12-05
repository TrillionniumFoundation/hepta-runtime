/* Qualification-only adapter around whole pinned CPython C functions.
   No C implementation from this file is used by the production HIA product. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <errno.h>
#include <limits.h>
typedef struct { const char *func; const char *err_msg; } PyStatus;
#define _PyStatus_OK() ((PyStatus){NULL,NULL})
#define _PyStatus_ERR(msg) ((PyStatus){__func__,(msg)})
#define _PyStatus_EXCEPTION(s) ((s).err_msg != NULL)
static PyStatus PyStatus_Error(const char *s) { return (PyStatus){NULL,s}; }
typedef union { unsigned char uc[24]; } _Py_HashSecret_t;
static _Py_HashSecret_t _Py_HashSecret;
#define MAX_HASH_SEED 4294967295UL
#define _PY_LONG_MAX_STR_DIGITS_THRESHOLD 640
#define _PY_LONG_DEFAULT_MAX_STR_DIGITS 4300
typedef struct {
 int use_environment, use_hash_seed;
 unsigned long hash_seed;
 int import_time, tracemalloc, int_max_str_digits, cpu_count;
 int thread_inherit_context, context_aware_warnings, use_frozen_modules;
} PyConfig;
static char **original_env;
static size_t original_env_count;
static char *observer_getenv(const char *name) {
 size_t n=strlen(name);
 for(size_t i=0;i<original_env_count;i++)
  if(strlen(original_env[i])>n && !memcmp(original_env[i],name,n) && original_env[i][n]=='=')return original_env[i]+n+1;
 return NULL;
}
#define getenv observer_getenv
/* The public helper has no -X options. Filesystem initialization is an
   explicit precondition of this isolated core-options observer. */
static const wchar_t *config_get_xoption(const PyConfig *c,const wchar_t *n){(void)c;(void)n;return NULL;}
static const wchar_t *config_get_xoption_value(const PyConfig *c,const wchar_t *n){(void)c;(void)n;return NULL;}
static PyStatus _PyConfig_InitPathConfig(PyConfig *c,int compute){(void)c;(void)compute;return _PyStatus_OK();}
