/* Read-only actual PyConfig/stdio observation; qualification only. Call with PyDLL. */
#include <Python.h>
#include <stdint.h>
#include <string.h>
extern const PyConfig *_Py_GetConfig(void);
static PyObject *as_bytes(const wchar_t *v){
 PyObject *u=PyUnicode_FromWideChar(v,-1);if(!u)return NULL;
 PyObject *b=PyUnicode_AsEncodedString(u,"utf-8","surrogatepass");Py_DECREF(u);return b;
}
uint64_t observe_stdio_config(unsigned char *o,uint64_t cap,uint64_t utf8,uint64_t codec){
 const PyConfig *c=_Py_GetConfig();PyObject *a=as_bytes(c->stdio_encoding),*b=as_bytes(c->stdio_errors);
 PyObject *stream=PySys_GetObject("stderr"),*u=stream?PyObject_GetAttrString(stream,"errors"):NULL;
 PyObject *d=u?PyUnicode_AsEncodedString(u,"utf-8","surrogatepass"):NULL;Py_XDECREF(u);
 uint64_t result=0xffffffffu;
 if(a&&b&&d){uint64_t n=PyBytes_GET_SIZE(a),m=PyBytes_GET_SIZE(b),z=PyBytes_GET_SIZE(d);if(cap>=64&&n<=cap-64&&m<=cap-64-n&&z<=cap-64-n-m){
  uint64_t h[8]={0,0,n,m,z,utf8,codec,0};memcpy(h,"HOBIOS01",8);memcpy(o,h,64);
  memcpy(o+64,PyBytes_AS_STRING(a),n);memcpy(o+64+n,PyBytes_AS_STRING(b),m);memcpy(o+64+n+m,PyBytes_AS_STRING(d),z);result=64+n+m+z;
 }}
 Py_XDECREF(a);Py_XDECREF(b);Py_XDECREF(d);return result;
}
