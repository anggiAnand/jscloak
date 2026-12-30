#ifndef JSCLOAK_SECURE_ZERO_H
#define JSCLOAK_SECURE_ZERO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(_WIN32)
  #include <windows.h>
  static inline void jsc_secure_zero(void *ptr, size_t length) {
    if (ptr != NULL && length != 0u) SecureZeroMemory(ptr, length);
  }
#elif defined(__STDC_LIB_EXT1__)
  static inline void jsc_secure_zero(void *ptr, size_t length) {
    if (ptr != NULL && length != 0u) (void)memset_s(ptr, length, 0, length);
  }
#elif !defined(__wasm__) && (defined(__GLIBC__) || defined(__APPLE__) || \
      defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || \
      defined(__DragonFly__))
  /* These supported libc/SDK families provide explicit_bzero. */
  static inline void jsc_secure_zero(void *ptr, size_t length) {
    if (ptr != NULL && length != 0u) explicit_bzero(ptr, length);
  }
#else
  /* Reviewed fallback: volatile stores prevent dead-store elimination. */
  static inline void jsc_secure_zero(void *ptr, size_t length) {
    volatile uint8_t *out = (volatile uint8_t *)ptr;
    if (out == NULL) return;
    while (length-- != 0u) *out++ = 0u;
  }
#endif

#endif
