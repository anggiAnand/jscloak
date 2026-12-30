#ifndef JSCLOAK_WASM_ASSERT_H
#define JSCLOAK_WASM_ASSERT_H
#ifdef NDEBUG
#define assert(expr) ((void)0)
#else
void __jsc_wasm_assert_fail(const char *expr, const char *file, unsigned int line);
#define assert(expr) ((expr) ? (void)0 : __jsc_wasm_assert_fail(#expr, __FILE__, __LINE__))
#endif
#endif
