#ifndef JSCLOAK_SECURE_ZERO_H
#define JSCLOAK_SECURE_ZERO_H

#ifndef __STDC_WANT_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#endif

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
#elif !defined(__wasm__) && !defined(__APPLE__) && ( \
      (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))) || \
      defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__DragonFly__))
  /* Do not assume macOS or pre-2.25 glibc exposes explicit_bzero. */
  static inline void jsc_secure_zero(void *ptr, size_t length) {
    if (ptr != NULL && length != 0u) explicit_bzero(ptr, length);
  }
#else
  /* Reviewed fallback: volatile stores prevent dead-store elimination. */
  static inline void jsc_secure_zero(void *ptr, size_t length) {
    volatile uint8_t *out = (volatile uint8_t *)ptr;
    if (out == NULL) return;
    while (length-- != 0u) *out++ = 0u;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : : "r"(ptr) : "memory");
#endif
  }
#endif

#endif
