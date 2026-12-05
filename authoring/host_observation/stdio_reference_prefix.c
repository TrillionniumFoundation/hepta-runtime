/* Qualification-only environment/locale adapter. All selected CPython functions
 * and the coercion-target declaration are materialized in full after this file.
 * This C is not a production dependency. Calls retain the Python GIL. */
#define _GNU_SOURCE
#include <Python.h>
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <locale.h>
#include <langinfo.h>
typedef struct { int use_environment; wchar_t *stdio_encoding,*stdio_errors; } StdioOriginalConfig;
typedef struct { int utf8_mode; } StdioOriginalPreConfig;
#define PyConfig StdioOriginalConfig
#define PyPreConfig StdioOriginalPreConfig
#define PyConfig_SetString stdio_original_set_string
#define _Py_GetEnv stdio_original_get_env
#define _Py_GetLocaleEncoding stdio_original_locale_encoding
#define _Py_IsLocaleCoercionTarget stdio_original_is_coercion_target
#define _PyStatus_OK() PyStatus_Ok()
#define _PyStatus_ERR(msg) PyStatus_Error(msg)
#define _PyStatus_NO_MEMORY() PyStatus_NoMemory()
#define _PyStatus_EXCEPTION(value) PyStatus_Exception(value)
#ifndef PY_COERCE_C_LOCALE
#define PY_COERCE_C_LOCALE 1
#endif
static char **observer_env;
static size_t observer_env_count;
static int observer_codec;
static char *observer_locale,*observer_codeset;
static char *observer_getenv(const char *key) {
 size_t n=strlen(key);
 for(size_t i=0;i<observer_env_count;i++)
  if(strlen(observer_env[i])>n && !memcmp(observer_env[i],key,n) && observer_env[i][n]=='=')return observer_env[i]+n+1;
 return NULL;
}
#define getenv observer_getenv
static char *observer_setlocale(int cat,const char *name){(void)cat;(void)name;return observer_locale;}
#define setlocale observer_setlocale
static char *observer_langinfo(nl_item item){(void)item;return observer_codeset;}
#define nl_langinfo observer_langinfo
static wchar_t *observer_wcsdup(const wchar_t *text){
 size_t n=wcslen(text)+1;wchar_t *p=PyMem_RawMalloc(n*sizeof(wchar_t));if(p)memcpy(p,text,n*sizeof(wchar_t));return p;
}
#define _PyMem_RawWcsdup observer_wcsdup
static char *observer_strdup(const char *text){
 size_t n=strlen(text)+1;char *p=PyMem_RawMalloc(n);if(p)memcpy(p,text,n);return p;
}
#define _PyMem_RawStrdup observer_strdup
static wchar_t *observer_decode_bytes(const char *text,size_t *length){
 PyObject *u=observer_codec==1?PyUnicode_DecodeUTF8(text,strlen(text),"surrogateescape"):PyUnicode_DecodeASCII(text,strlen(text),"surrogateescape");
 if(!u){if(length)*length=(size_t)-2;return NULL;}
 Py_ssize_t n=0;wchar_t *p=PyUnicode_AsWideCharString(u,&n);Py_DECREF(u);
 if(!p){if(length)*length=(size_t)-1;return NULL;}
 wchar_t *copy=observer_wcsdup(p);PyMem_Free(p);if(length)*length=(size_t)n;return copy;
}
#define Py_DecodeLocale observer_decode_bytes
#define _Py_ERROR_SURROGATEESCAPE 1
static int decode_current_locale(const char *text,wchar_t **out,size_t *length,const char **reason,int errors){
 (void)reason;(void)errors;*out=observer_decode_bytes(text,length);return *out?0:-1;
}
static PyStatus _Py_PreInitializeFromConfig(const PyConfig *config,const void *args){(void)config;(void)args;return PyStatus_Ok();}
#define CONFIG_SET_BYTES_STR(config,config_str,str,NAME) config_set_bytes_string(config,config_str,str,"cannot decode " NAME)
