#ifndef JSCLOAK_WASM_INTTYPES_H
#define JSCLOAK_WASM_INTTYPES_H
#include <stdint.h>
typedef int64_t intmax_t;
typedef uint64_t uintmax_t;
#define PRId64 "lld"
#define PRIi64 "lli"
#define PRIo64 "llo"
#define PRIu64 "llu"
#define PRIx64 "llx"
#define PRIX64 "llX"
#define PRId32 "d"
#define PRIu32 "u"
#define PRIx32 "x"
#define PRIX32 "X"
#endif
