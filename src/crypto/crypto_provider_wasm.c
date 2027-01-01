#include "secure_zero.h"

#include <stddef.h>
#include <stdint.h>
#include <limits.h>

#include "Hacl_HPKE_Curve51_CP32_SHA256.h"
#include "Hacl_AEAD_Chacha20Poly1305.h"
#include "Hacl_Curve25519_51.h"
#include "monocypher.h"

#define JSC_MAX_DATA_BYTES (256u * 1024u * 1024u)
#define JSC_MAX_AAD_BYTES (1024u * 1024u)
#define JSC_MAX_INFO_BYTES 4096u
#define JSC_MAX_PASSWORD_BYTES 1024u
#define JSC_ARGON2_MAX_MEMORY_KIB (64u * 1024u)
#define JSC_ARGON2_MAX_WORK_KIB_PASSES (256u * 1024u)
#define JSC_ARGON2_MAX_PASSES 10u
#define JSC_ARGON2_MAX_LANES 16u
#define JSC_WASM_MAX_MEMORY_BYTES (512u * 1024u * 1024u)

extern unsigned char __heap_base;
static uintptr_t jsc_heap_start;
static uintptr_t jsc_heap_cursor;
#define JSC_MAX_TRACKED_ALLOCS 16u
typedef struct { uintptr_t start; uint32_t length; } JscAllocation;
static JscAllocation jsc_allocations[JSC_MAX_TRACKED_ALLOCS];
static uint32_t jsc_allocation_count;

static int jsc_range_valid(uint32_t pointer, uint32_t length) {
    if (pointer == 0u) return 0;
    const uintptr_t start = (uintptr_t)pointer;
    for (uint32_t i = 0u; i < jsc_allocation_count; i++) {
        if (jsc_allocations[i].start == start &&
            (uintptr_t)length <= (uintptr_t)jsc_allocations[i].length) return 1;
    }
    return 0;
}

static int jsc_ensure_memory(uintptr_t end) {
    uintptr_t current;
    size_t pages;
    size_t add_pages;
    if (end > JSC_WASM_MAX_MEMORY_BYTES) return 0;
    current = (uintptr_t)__builtin_wasm_memory_size(0) * 65536u;
    if (end <= current) return 1;
    add_pages = (size_t)((end - current + 65535u) / 65536u);
    pages = __builtin_wasm_memory_grow(0, add_pages);
    return pages != (size_t)-1;
}

__attribute__((visibility("default"))) uint32_t w_alloc(uint32_t length) {
    uintptr_t start;
    uintptr_t end;
    if (jsc_heap_start == 0u) {
        jsc_heap_start = ((uintptr_t)&__heap_base + 15u) & ~(uintptr_t)15u;
        jsc_heap_cursor = jsc_heap_start;
    }
    if (jsc_allocation_count >= JSC_MAX_TRACKED_ALLOCS) return 0u;
    if (jsc_heap_cursor > UINTPTR_MAX - 15u) return 0u;
    start = (jsc_heap_cursor + 15u) & ~(uintptr_t)15u;
    if (length == 0u) length = 1u;
    if ((uintptr_t)length > UINTPTR_MAX - start) return 0u;
    end = start + (uintptr_t)length;
    if (end > UINT32_MAX || !jsc_ensure_memory(end)) return 0u;
    jsc_allocations[jsc_allocation_count++] = (JscAllocation){ start, length };
    jsc_heap_cursor = end;
    return (uint32_t)start;
}

__attribute__((visibility("default"))) void w_reset(void) {
    if (jsc_heap_start != 0u && jsc_heap_cursor > jsc_heap_start) {
        jsc_secure_zero((void *)jsc_heap_start, (size_t)(jsc_heap_cursor - jsc_heap_start));
    }
    jsc_heap_cursor = jsc_heap_start;
    jsc_secure_zero(jsc_allocations, sizeof(jsc_allocations));
    jsc_allocation_count = 0u;
}

__attribute__((visibility("default"))) int32_t w_aead_encrypt(
    uint32_t key_ptr, uint32_t nonce_ptr, uint32_t aad_ptr, uint32_t aad_len,
    uint32_t plain_ptr, uint32_t plain_len, uint32_t out_ptr) {
    uint8_t *key = (uint8_t *)(uintptr_t)key_ptr;
    uint8_t *nonce = (uint8_t *)(uintptr_t)nonce_ptr;
    uint8_t *aad = (uint8_t *)(uintptr_t)aad_ptr;
    uint8_t *plain = (uint8_t *)(uintptr_t)plain_ptr;
    uint8_t *out = (uint8_t *)(uintptr_t)out_ptr;
    if (plain_len == 0u || plain_len > JSC_MAX_DATA_BYTES || plain_len > UINT32_MAX - 16u ||
        aad_len > JSC_MAX_AAD_BYTES || !jsc_range_valid(key_ptr, 32u) ||
        !jsc_range_valid(nonce_ptr, 12u) || !jsc_range_valid(aad_ptr, aad_len) ||
        !jsc_range_valid(plain_ptr, plain_len) || !jsc_range_valid(out_ptr, plain_len + 16u)) return -1;
    Hacl_AEAD_Chacha20Poly1305_encrypt(
        out, out + plain_len, plain, plain_len, aad, aad_len, key, nonce);
    return 0;
}

__attribute__((visibility("default"))) int32_t w_aead_decrypt(
    uint32_t key_ptr, uint32_t nonce_ptr, uint32_t aad_ptr, uint32_t aad_len,
    uint32_t combined_ptr, uint32_t combined_len, uint32_t out_ptr) {
    uint8_t *key = (uint8_t *)(uintptr_t)key_ptr;
    uint8_t *nonce = (uint8_t *)(uintptr_t)nonce_ptr;
    uint8_t *aad = (uint8_t *)(uintptr_t)aad_ptr;
    uint8_t *combined = (uint8_t *)(uintptr_t)combined_ptr;
    uint8_t *out = (uint8_t *)(uintptr_t)out_ptr;
    uint32_t plain_len;
    uint32_t status;
    if (combined_len <= 16u || combined_len > JSC_MAX_DATA_BYTES + 16u ||
        aad_len > JSC_MAX_AAD_BYTES || !jsc_range_valid(key_ptr, 32u) ||
        !jsc_range_valid(nonce_ptr, 12u) || !jsc_range_valid(aad_ptr, aad_len) ||
        !jsc_range_valid(combined_ptr, combined_len) ||
        !jsc_range_valid(out_ptr, combined_len - 16u)) return -1;
    plain_len = combined_len - 16u;
    status = Hacl_AEAD_Chacha20Poly1305_decrypt(
        out, combined, plain_len, aad, aad_len, key, nonce, combined + plain_len);
    if (status != 0u) {
        jsc_secure_zero(out, plain_len);
        return -2;
    }
    return 0;
}

__attribute__((visibility("default"))) int32_t w_argon2id(
    uint32_t password_ptr, uint32_t password_len, uint32_t salt_ptr, uint32_t salt_len,
    uint32_t memory_kib, uint32_t passes, uint32_t lanes, uint32_t out_ptr) {
    uint8_t *password = (uint8_t *)(uintptr_t)password_ptr;
    uint8_t *salt = (uint8_t *)(uintptr_t)salt_ptr;
    uint8_t *out = (uint8_t *)(uintptr_t)out_ptr;
    void *work_area;
    size_t work_bytes;
    crypto_argon2_config config;
    crypto_argon2_inputs inputs;
    if (password_len == 0u || password_len > JSC_MAX_PASSWORD_BYTES || salt_len != 16u ||
        !jsc_range_valid(password_ptr, password_len) || !jsc_range_valid(salt_ptr, 16u) ||
        !jsc_range_valid(out_ptr, 32u) ||
        lanes == 0u || lanes > JSC_ARGON2_MAX_LANES ||
        passes == 0u || passes > JSC_ARGON2_MAX_PASSES ||
        memory_kib < 8u * lanes || memory_kib > JSC_ARGON2_MAX_MEMORY_KIB ||
        memory_kib > JSC_ARGON2_MAX_WORK_KIB_PASSES / passes) return -1;
    work_bytes = (size_t)memory_kib * 1024u;
    if (work_bytes > UINT32_MAX) return -1;
    work_area = (void *)(uintptr_t)w_alloc((uint32_t)work_bytes);
    if (!work_area) return -2;
    config = (crypto_argon2_config){ CRYPTO_ARGON2_ID, memory_kib, passes, lanes };
    inputs = (crypto_argon2_inputs){ password, salt, password_len, salt_len };
    crypto_argon2(out, 32u, work_area, config, inputs, crypto_argon2_no_extras);
    return 0;
}

__attribute__((visibility("default"))) int32_t w_hpke_seal(
    uint32_t sk_e_ptr, uint32_t pk_r_ptr, uint32_t info_ptr, uint32_t info_len,
    uint32_t aad_ptr, uint32_t aad_len, uint32_t plain_ptr, uint32_t plain_len,
    uint32_t enc_ptr, uint32_t out_ptr) {
    uint8_t *sk_e = (uint8_t *)(uintptr_t)sk_e_ptr;
    uint8_t *pk_r = (uint8_t *)(uintptr_t)pk_r_ptr;
    uint8_t *info = (uint8_t *)(uintptr_t)info_ptr;
    uint8_t *aad = (uint8_t *)(uintptr_t)aad_ptr;
    uint8_t *plain = (uint8_t *)(uintptr_t)plain_ptr;
    uint8_t *enc = (uint8_t *)(uintptr_t)enc_ptr;
    uint8_t *out = (uint8_t *)(uintptr_t)out_ptr;
    uint8_t private_copy[32];
    uint32_t status;
    if (info_len > JSC_MAX_INFO_BYTES || aad_len > JSC_MAX_AAD_BYTES ||
        plain_len == 0u || plain_len > JSC_MAX_DATA_BYTES || plain_len > UINT32_MAX - 16u ||
        !jsc_range_valid(sk_e_ptr, 32u) || !jsc_range_valid(pk_r_ptr, 32u) ||
        !jsc_range_valid(info_ptr, info_len) || !jsc_range_valid(aad_ptr, aad_len) ||
        !jsc_range_valid(plain_ptr, plain_len) || !jsc_range_valid(enc_ptr, 32u) ||
        !jsc_range_valid(out_ptr, plain_len + 16u)) return -1;
    for (uint32_t i = 0; i < 32u; i++) private_copy[i] = sk_e[i];
    status = Hacl_HPKE_Curve51_CP32_SHA256_sealBase(
        private_copy, pk_r, info_len, info, aad_len, aad,
        plain_len, plain, enc, out);
    jsc_secure_zero(private_copy, sizeof(private_copy));
    return status == 0u ? 0 : -2;
}

__attribute__((visibility("default"))) int32_t w_hpke_open(
    uint32_t enc_ptr, uint32_t sk_r_ptr, uint32_t info_ptr, uint32_t info_len,
    uint32_t aad_ptr, uint32_t aad_len, uint32_t combined_ptr, uint32_t combined_len,
    uint32_t out_ptr) {
    uint8_t *enc = (uint8_t *)(uintptr_t)enc_ptr;
    uint8_t *sk_r = (uint8_t *)(uintptr_t)sk_r_ptr;
    uint8_t *info = (uint8_t *)(uintptr_t)info_ptr;
    uint8_t *aad = (uint8_t *)(uintptr_t)aad_ptr;
    uint8_t *combined = (uint8_t *)(uintptr_t)combined_ptr;
    uint8_t *out = (uint8_t *)(uintptr_t)out_ptr;
    uint8_t private_copy[32];
    uint32_t status;
    if (info_len > JSC_MAX_INFO_BYTES || aad_len > JSC_MAX_AAD_BYTES ||
        combined_len <= 16u || combined_len > JSC_MAX_DATA_BYTES + 16u ||
        !jsc_range_valid(enc_ptr, 32u) || !jsc_range_valid(sk_r_ptr, 32u) ||
        !jsc_range_valid(info_ptr, info_len) || !jsc_range_valid(aad_ptr, aad_len) ||
        !jsc_range_valid(combined_ptr, combined_len) ||
        !jsc_range_valid(out_ptr, combined_len - 16u)) return -1;
    for (uint32_t i = 0; i < 32u; i++) private_copy[i] = sk_r[i];
    status = Hacl_HPKE_Curve51_CP32_SHA256_openBase(
        enc, private_copy, info_len, info, aad_len, aad,
        combined_len, combined, out);
    jsc_secure_zero(private_copy, sizeof(private_copy));
    if (status != 0u) {
        jsc_secure_zero(out, combined_len - 16u);
        return -2;
    }
    return 0;
}

__attribute__((visibility("default"))) int32_t w_x25519_public(
    uint32_t private_ptr, uint32_t public_ptr) {
    uint8_t *private_key = (uint8_t *)(uintptr_t)private_ptr;
    uint8_t *public_key = (uint8_t *)(uintptr_t)public_ptr;
    uint8_t private_copy[32];
    if (!jsc_range_valid(private_ptr, 32u) || !jsc_range_valid(public_ptr, 32u)) return -1;
    for (uint32_t i = 0; i < 32u; i++) private_copy[i] = private_key[i];
    Hacl_Curve25519_51_secret_to_public(public_key, private_copy);
    jsc_secure_zero(private_copy, sizeof(private_copy));
    return 0;
}

void *jsc_wasm_malloc(size_t size) {
    if (size > UINT32_MAX) return NULL;
    return (void *)(uintptr_t)w_alloc((uint32_t)size);
}
void *jsc_wasm_calloc(size_t count, size_t size) {
    size_t total;
    void *value;
    if (size != 0u && count > SIZE_MAX / size) return NULL;
    total = count * size;
    if (total > UINT32_MAX) return NULL;
    value = jsc_wasm_malloc(total);
    if (value) memset(value, 0, total);
    return value;
}
void jsc_wasm_free(void *value) { (void)value; }

/* Freestanding compiler runtime helper for HACL's 128-bit arithmetic. */
#if defined(__SIZEOF_INT128__)
__extension__ typedef unsigned __int128 jsc_u128;
jsc_u128 __multi3(jsc_u128 left, jsc_u128 right) {
    uint32_t a[4] = { (uint32_t)left, (uint32_t)(left >> 32), (uint32_t)(left >> 64), (uint32_t)(left >> 96) };
    uint32_t b[4] = { (uint32_t)right, (uint32_t)(right >> 32), (uint32_t)(right >> 64), (uint32_t)(right >> 96) };
    uint32_t out[4] = { 0u, 0u, 0u, 0u };
    for (uint32_t i = 0; i < 4u; i++) {
        uint64_t carry = 0u;
        for (uint32_t j = 0; j < 4u - i; j++) {
            uint32_t k = i + j;
            uint64_t value = (uint64_t)a[i] * (uint64_t)b[j] + (uint64_t)out[k] + carry;
            out[k] = (uint32_t)value;
            carry = value >> 32;
        }
    }
    uint64_t low = (uint64_t)out[0] | ((uint64_t)out[1] << 32);
    uint64_t high = (uint64_t)out[2] | ((uint64_t)out[3] << 32);
    jsc_u128 result = ((jsc_u128)high << 64) | (jsc_u128)low;
    jsc_secure_zero(a, sizeof(a));
    jsc_secure_zero(b, sizeof(b));
    jsc_secure_zero(out, sizeof(out));
    return result;
}
#endif

/* Freestanding C runtime functions required by the pinned provider sources. */
void *memcpy(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const volatile uint8_t *s = (const volatile uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const volatile uint8_t *s = (const volatile uint8_t *)src;
    if ((uintptr_t)d < (uintptr_t)s) { for (size_t i = 0; i < n; i++) d[i] = s[i]; }
    else if ((uintptr_t)d > (uintptr_t)s) { while (n != 0u) { n--; d[n] = s[n]; } }
    return dst;
}
void *memset(void *dst, int value, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)value;
    return dst;
}
int memcmp(const void *a, const void *b, size_t n) {
    const volatile uint8_t *x = (const volatile uint8_t *)a;
    const volatile uint8_t *y = (const volatile uint8_t *)b;
    for (size_t i = 0; i < n; i++) if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    return 0;
}
