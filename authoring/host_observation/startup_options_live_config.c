/* Read-only qualification observer of the actual initialized CPython config.
 * Called through ctypes.PyDLL with the original GIL held; never production code. */
#include <Python.h>
#include <stdint.h>
extern const PyConfig *_Py_GetConfig(void);
void observe_startup_config(uint64_t *o) {
 const PyConfig *c=_Py_GetConfig();
 o[0]=c->int_max_str_digits;
 o[1]=c->use_hash_seed;
 o[2]=c->hash_seed;
 o[3]=(uint64_t)(int64_t)c->cpu_count;
 o[4]=c->import_time;
 o[5]=c->tracemalloc;
 o[6]=c->thread_inherit_context;
 o[7]=c->context_aware_warnings;
 o[8]=1;
 o[9]=c->use_frozen_modules;
}
