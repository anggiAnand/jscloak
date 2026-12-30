#ifndef JSCLOAK_WASM_STDLIB_H
#define JSCLOAK_WASM_STDLIB_H
#include <stddef.h>
void *jsc_wasm_malloc(size_t size);
void *jsc_wasm_calloc(size_t count, size_t size);
void jsc_wasm_free(void *ptr);
void *malloc(size_t size);
void free(void *ptr);
void *calloc(size_t count, size_t size);
void abort(void);
void exit(int status);
#endif
