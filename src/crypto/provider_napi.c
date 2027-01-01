#define NAPI_VERSION 8
#include "secure_zero.h"

#include <node_api.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#if defined(_WIN32)
  #include <windows.h>
  #include <wincred.h>
  #include <wchar.h>
#elif defined(__APPLE__)
  #include <CoreFoundation/CoreFoundation.h>
  #include <Security/Security.h>
#endif

#include "Hacl_HPKE_Curve51_CP32_SHA256.h"
#include "Hacl_AEAD_Chacha20Poly1305.h"
#include "Hacl_Curve25519_51.h"
#include "monocypher.h"

#define MAX_DATA_BYTES (256u * 1024u * 1024u)
#define MAX_AAD_BYTES (1024u * 1024u)
#define MAX_INFO_BYTES 4096u
#define MAX_PASSWORD_BYTES 1024u
#define ARGON2_MAX_MEMORY_KIB (64u * 1024u)
#define ARGON2_MAX_WORK_KIB_PASSES (256u * 1024u)
#define ARGON2_MAX_PASSES 10u
#define ARGON2_MAX_LANES 16u

static napi_value throw_type(napi_env env, const char *message) {
    napi_throw_type_error(env, NULL, message);
    return NULL;
}

static napi_value throw_error(napi_env env, const char *message) {
    napi_throw_error(env, NULL, message);
    return NULL;
}

static int get_buffer(napi_env env, napi_value value, uint8_t **data, size_t *length, const char *name) {
    bool is_typed_array = false;
    if (napi_is_typedarray(env, value, &is_typed_array) != napi_ok) {
        throw_type(env, "Unable to inspect byte input.");
        return 0;
    }

    void *ptr = NULL;
    if (is_typed_array) {
        napi_typedarray_type array_type = napi_int8_array;
        size_t element_length = 0;
        napi_value array_buffer = NULL;
        size_t byte_offset = 0;
        if (napi_get_typedarray_info(env, value, &array_type, &element_length, &ptr,
                                     &array_buffer, &byte_offset) != napi_ok ||
            array_type != napi_uint8_array) {
            char message[128];
            snprintf(message, sizeof(message), "%s must be a Buffer or Uint8Array", name);
            throw_type(env, message);
            return 0;
        }
        *length = element_length;
    } else {
        bool is_buffer = false;
        if (napi_is_buffer(env, value, &is_buffer) != napi_ok || !is_buffer ||
            napi_get_buffer_info(env, value, &ptr, length) != napi_ok) {
            char message[128];
            snprintf(message, sizeof(message), "%s must be a Buffer or Uint8Array", name);
            throw_type(env, message);
            return 0;
        }
    }

    static uint8_t empty_buffer;
    if (ptr == NULL && *length != 0) {
        char message[128];
        snprintf(message, sizeof(message), "%s has an invalid data pointer", name);
        throw_type(env, message);
        return 0;
    }
    *data = ptr == NULL ? &empty_buffer : (uint8_t *)ptr;
    return 1;
}

static int get_uint32(napi_env env, napi_value value, uint32_t *out, const char *name) {
    napi_valuetype type;
    if (napi_typeof(env, value, &type) != napi_ok || type != napi_number) {
        char message[128];
        snprintf(message, sizeof(message), "%s must be an integer", name);
        throw_type(env, message);
        return 0;
    }
    double number = 0;
    if (napi_get_value_double(env, value, &number) != napi_ok ||
        number < 0 || number > UINT32_MAX || number != (double)(uint32_t)number) {
        char message[128];
        snprintf(message, sizeof(message), "%s must be an unsigned 32-bit integer", name);
        throw_type(env, message);
        return 0;
    }
    *out = (uint32_t)number;
    return 1;
}

static napi_value make_buffer(napi_env env, size_t length, uint8_t **data) {
    napi_value result;
    void *buffer_data = NULL;
    if (napi_create_buffer(env, length, &buffer_data, &result) != napi_ok) {
        throw_error(env, "Unable to allocate crypto output buffer.");
        return NULL;
    }
    *data = (uint8_t *)buffer_data;
    return result;
}

static napi_value aead_encrypt(napi_env env, napi_callback_info info) {
    napi_value argv[4];
    size_t argc = 4;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 4)
        return throw_type(env, "aeadEncrypt expects key, nonce, AAD, and plaintext Buffers.");
    uint8_t *key, *nonce, *aad, *plain;
    size_t key_len, nonce_len, aad_len, plain_len;
    if (!get_buffer(env, argv[0], &key, &key_len, "key") ||
        !get_buffer(env, argv[1], &nonce, &nonce_len, "nonce") ||
        !get_buffer(env, argv[2], &aad, &aad_len, "AAD") ||
        !get_buffer(env, argv[3], &plain, &plain_len, "plaintext")) return NULL;
    if (key_len != 32 || nonce_len != 12)
        return throw_type(env, "ChaCha20-Poly1305 requires a 32-byte key and 12-byte nonce.");
    if (aad_len > MAX_AAD_BYTES || plain_len == 0 || plain_len > MAX_DATA_BYTES)
        return throw_type(env, "AEAD input length is outside the supported bounds.");

    uint8_t *combined = NULL;
    napi_value result = make_buffer(env, plain_len + 16u, &combined);
    if (!result) return NULL;
    Hacl_AEAD_Chacha20Poly1305_encrypt(
        combined, combined + plain_len, plain, (uint32_t)plain_len,
        aad, (uint32_t)aad_len, key, nonce);
    return result;
}

static napi_value aead_decrypt(napi_env env, napi_callback_info info) {
    napi_value argv[4];
    size_t argc = 4;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 4)
        return throw_type(env, "aeadDecrypt expects key, nonce, AAD, and ciphertext-with-tag Buffers.");
    uint8_t *key, *nonce, *aad, *combined;
    size_t key_len, nonce_len, aad_len, combined_len;
    if (!get_buffer(env, argv[0], &key, &key_len, "key") ||
        !get_buffer(env, argv[1], &nonce, &nonce_len, "nonce") ||
        !get_buffer(env, argv[2], &aad, &aad_len, "AAD") ||
        !get_buffer(env, argv[3], &combined, &combined_len, "ciphertext")) return NULL;
    if (key_len != 32 || nonce_len != 12)
        return throw_type(env, "ChaCha20-Poly1305 requires a 32-byte key and 12-byte nonce.");
    if (aad_len > MAX_AAD_BYTES || combined_len <= 16u ||
        combined_len > MAX_DATA_BYTES + 16u)
        return throw_type(env, "AEAD input length is outside the supported bounds.");

    size_t plain_len = combined_len - 16u;
    uint8_t *plain = NULL;
    napi_value result = make_buffer(env, plain_len, &plain);
    if (!result) return NULL;
    uint32_t status = Hacl_AEAD_Chacha20Poly1305_decrypt(
        plain, combined, (uint32_t)plain_len,
        aad, (uint32_t)aad_len, key, nonce, combined + plain_len);
    if (status != 0u) {
        jsc_secure_zero(plain, plain_len);
        return throw_error(env, "Authentication failed.");
    }
    return result;
}

static napi_value argon2id(napi_env env, napi_callback_info info) {
    napi_value argv[5];
    size_t argc = 5;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 5)
        return throw_type(env, "argon2id expects password, salt, memoryKiB, passes, and lanes.");
    uint8_t *password, *salt;
    size_t password_len, salt_len;
    uint32_t memory_kib, passes, lanes;
    if (!get_buffer(env, argv[0], &password, &password_len, "password") ||
        !get_buffer(env, argv[1], &salt, &salt_len, "salt") ||
        !get_uint32(env, argv[2], &memory_kib, "memoryKiB") ||
        !get_uint32(env, argv[3], &passes, "passes") ||
        !get_uint32(env, argv[4], &lanes, "lanes")) return NULL;
    if (password_len == 0 || password_len > MAX_PASSWORD_BYTES || salt_len != 16)
        return throw_type(env, "Argon2id requires a 1-1024 byte password and a 16-byte salt.");
    if (lanes == 0 || lanes > ARGON2_MAX_LANES ||
        passes == 0 || passes > ARGON2_MAX_PASSES ||
        memory_kib < 8u * lanes || memory_kib > ARGON2_MAX_MEMORY_KIB ||
        memory_kib > ARGON2_MAX_WORK_KIB_PASSES / passes)
        return throw_type(env, "Argon2id parameters are outside the accepted limits.");

    size_t work_bytes = (size_t)memory_kib * 1024u;
    void *work_area = malloc(work_bytes);
    if (!work_area) return throw_error(env, "Unable to allocate Argon2id workspace.");

    uint8_t *out = NULL;
    napi_value result = make_buffer(env, 32u, &out);
    if (!result) {
        jsc_secure_zero(work_area, work_bytes);
        free(work_area);
        return NULL;
    }
    crypto_argon2_config config = { CRYPTO_ARGON2_ID, memory_kib, passes, lanes };
    crypto_argon2_inputs inputs = { password, salt, (uint32_t)password_len, (uint32_t)salt_len };
    crypto_argon2(out, 32u, work_area, config, inputs, crypto_argon2_no_extras);
    jsc_secure_zero(work_area, work_bytes);
    free(work_area);
    return result;
}

static napi_value hpke_seal(napi_env env, napi_callback_info info) {
    napi_value argv[5];
    size_t argc = 5;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 5)
        return throw_type(env, "hpkeSeal expects ephemeral private key, recipient public key, info, AAD, and plaintext Buffers.");
    uint8_t *sk_e, *pk_r, *hpke_info, *aad, *plain;
    size_t sk_e_len, pk_r_len, info_len, aad_len, plain_len;
    if (!get_buffer(env, argv[0], &sk_e, &sk_e_len, "ephemeral private key") ||
        !get_buffer(env, argv[1], &pk_r, &pk_r_len, "recipient public key") ||
        !get_buffer(env, argv[2], &hpke_info, &info_len, "HPKE info") ||
        !get_buffer(env, argv[3], &aad, &aad_len, "AAD") ||
        !get_buffer(env, argv[4], &plain, &plain_len, "plaintext")) return NULL;
    if (sk_e_len != 32 || pk_r_len != 32)
        return throw_type(env, "HPKE X25519 keys must be 32 bytes.");
    if (info_len > MAX_INFO_BYTES || aad_len > MAX_AAD_BYTES ||
        plain_len == 0 || plain_len > MAX_DATA_BYTES)
        return throw_type(env, "HPKE input length is outside the supported bounds.");

    uint8_t sk_e_copy[32];
    memcpy(sk_e_copy, sk_e, sizeof(sk_e_copy));
    uint8_t *enc = NULL, *ciphertext = NULL;
    napi_value enc_value = make_buffer(env, 32u, &enc);
    if (!enc_value) {
        jsc_secure_zero(sk_e_copy, sizeof(sk_e_copy));
        return NULL;
    }
    napi_value ct_value = make_buffer(env, plain_len + 16u, &ciphertext);
    if (!ct_value) {
        jsc_secure_zero(sk_e_copy, sizeof(sk_e_copy));
        return NULL;
    }

    uint32_t status = Hacl_HPKE_Curve51_CP32_SHA256_sealBase(
        sk_e_copy, pk_r, (uint32_t)info_len, hpke_info,
        (uint32_t)aad_len, aad, (uint32_t)plain_len, plain, enc, ciphertext);
    jsc_secure_zero(sk_e_copy, sizeof(sk_e_copy));
    if (status != 0u) {
        jsc_secure_zero(ciphertext, plain_len + 16u);
        return throw_error(env, "HPKE sealing failed.");
    }

    napi_value result;
    if (napi_create_object(env, &result) != napi_ok ||
        napi_set_named_property(env, result, "enc", enc_value) != napi_ok ||
        napi_set_named_property(env, result, "ciphertext", ct_value) != napi_ok) {
        jsc_secure_zero(ciphertext, plain_len + 16u);
        return throw_error(env, "Unable to create HPKE result.");
    }
    return result;
}

static napi_value hpke_open(napi_env env, napi_callback_info info) {
    napi_value argv[5];
    size_t argc = 5;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 5)
        return throw_type(env, "hpkeOpen expects encapsulated key, recipient private key, info, AAD, and ciphertext-with-tag Buffers.");
    uint8_t *enc, *sk_r, *hpke_info, *aad, *combined;
    size_t enc_len, sk_r_len, info_len, aad_len, combined_len;
    if (!get_buffer(env, argv[0], &enc, &enc_len, "encapsulated key") ||
        !get_buffer(env, argv[1], &sk_r, &sk_r_len, "recipient private key") ||
        !get_buffer(env, argv[2], &hpke_info, &info_len, "HPKE info") ||
        !get_buffer(env, argv[3], &aad, &aad_len, "AAD") ||
        !get_buffer(env, argv[4], &combined, &combined_len, "ciphertext")) return NULL;
    if (enc_len != 32 || sk_r_len != 32)
        return throw_type(env, "HPKE X25519 keys must be 32 bytes.");
    if (info_len > MAX_INFO_BYTES || aad_len > MAX_AAD_BYTES ||
        combined_len <= 16u || combined_len > MAX_DATA_BYTES + 16u)
        return throw_type(env, "HPKE input length is outside the supported bounds.");

    size_t plain_len = combined_len - 16u;
    uint8_t sk_r_copy[32];
    memcpy(sk_r_copy, sk_r, sizeof(sk_r_copy));
    uint8_t *plain = NULL;
    napi_value result = make_buffer(env, plain_len, &plain);
    if (!result) {
        jsc_secure_zero(sk_r_copy, sizeof(sk_r_copy));
        return NULL;
    }
    uint32_t status = Hacl_HPKE_Curve51_CP32_SHA256_openBase(
        enc, sk_r_copy, (uint32_t)info_len, hpke_info,
        (uint32_t)aad_len, aad, (uint32_t)combined_len, combined, plain);
    jsc_secure_zero(sk_r_copy, sizeof(sk_r_copy));
    if (status != 0u) {
        jsc_secure_zero(plain, plain_len);
        return throw_error(env, "Authentication failed.");
    }
    return result;
}

static napi_value x25519_public(napi_env env, napi_callback_info info) {
    napi_value argv[1];
    size_t argc = 1;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 1)
        return throw_type(env, "x25519Public expects a 32-byte private key Buffer.");
    uint8_t *private_key;
    size_t private_len;
    if (!get_buffer(env, argv[0], &private_key, &private_len, "private key")) return NULL;
    if (private_len != 32) return throw_type(env, "X25519 private keys must be 32 bytes.");

    uint8_t private_copy[32];
    memcpy(private_copy, private_key, sizeof(private_copy));
    uint8_t *public_key = NULL;
    napi_value result = make_buffer(env, 32u, &public_key);
    if (!result) {
        jsc_secure_zero(private_copy, sizeof(private_copy));
        return NULL;
    }
    Hacl_Curve25519_51_secret_to_public(public_key, private_copy);
    jsc_secure_zero(private_copy, sizeof(private_copy));
    return result;
}

static napi_value wipe_buffer(napi_env env, napi_callback_info info) {
    napi_value argv[1];
    size_t argc = 1;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 1)
        return throw_type(env, "wipe expects one Buffer.");
    uint8_t *data;
    size_t length;
    if (!get_buffer(env, argv[0], &data, &length, "value")) return NULL;
    jsc_secure_zero(data, length);
    napi_value undefined;
    napi_get_undefined(env, &undefined);
    return undefined;
}


static int get_utf8_string(napi_env env, napi_value value, char **result, size_t max_length) {
    napi_valuetype type;
    size_t length = 0;
    if (napi_typeof(env, value, &type) != napi_ok || type != napi_string ||
        napi_get_value_string_utf8(env, value, NULL, 0, &length) != napi_ok ||
        length == 0 || length > max_length) {
        throw_type(env, "Credential-store identifier must be a short UTF-8 string.");
        return 0;
    }
    char *text = (char *)malloc(length + 1u);
    if (!text) {
        throw_error(env, "Unable to allocate credential-store identifier.");
        return 0;
    }
    size_t written = 0;
    if (napi_get_value_string_utf8(env, value, text, length + 1u, &written) != napi_ok ||
        written != length || memchr(text, 0, length) != NULL) {
        jsc_secure_zero(text, length + 1u);
        free(text);
        throw_type(env, "Credential-store identifier is invalid.");
        return 0;
    }
    *result = text;
    return 1;
}

static int valid_bundle_fingerprint(const char *value) {
    if (!value || strlen(value) != 24u) return 0;
    for (size_t i = 0; i < 24u; i++) {
        char c = value[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static napi_value make_boolean(napi_env env, bool value) {
    napi_value result;
    if (napi_get_boolean(env, value, &result) != napi_ok) return throw_error(env, "Unable to create credential-store result.");
    return result;
}

#if defined(_WIN32)
static wchar_t *credential_target_name(const char *fingerprint) {
    char target[64];
    int written = snprintf(target, sizeof(target), "JSCloak/ProtectedArtifact/%s", fingerprint);
    if (written <= 0 || (size_t)written >= sizeof(target)) return NULL;
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target, -1, NULL, 0);
    if (count <= 0) return NULL;
    wchar_t *wide = (wchar_t *)malloc((size_t)count * sizeof(wchar_t));
    if (!wide) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target, -1, wide, count) != count) {
        jsc_secure_zero(wide, (size_t)count * sizeof(wchar_t));
        free(wide);
        return NULL;
    }
    return wide;
}
#elif defined(__APPLE__)
static CFMutableDictionaryRef keychain_query(const char *fingerprint, bool return_data) {
    CFStringRef service = CFStringCreateWithCString(kCFAllocatorDefault,
        "com.jscloak.protected-artifact.v1", kCFStringEncodingUTF8);
    CFStringRef account = CFStringCreateWithCString(kCFAllocatorDefault,
        fingerprint, kCFStringEncodingUTF8);
    if (!service || !account) {
        if (service) CFRelease(service);
        if (account) CFRelease(account);
        return NULL;
    }
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!query) {
        CFRelease(service);
        CFRelease(account);
        return NULL;
    }
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, service);
    CFDictionarySetValue(query, kSecAttrAccount, account);
    if (!return_data) {
        CFDictionarySetValue(query, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    }
    if (return_data) {
        CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
        CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);
    }
    CFRelease(service);
    CFRelease(account);
    return query;
}
#endif

static napi_value credential_store_set(napi_env env, napi_callback_info info) {
    napi_value argv[2];
    size_t argc = 2;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 2)
        return throw_type(env, "credentialStoreSet expects a bundle fingerprint and 32-byte DEK.");
    char *fingerprint = NULL;
    if (!get_utf8_string(env, argv[0], &fingerprint, 64u)) return NULL;
    uint8_t *dek = NULL;
    size_t dek_len = 0;
    if (!get_buffer(env, argv[1], &dek, &dek_len, "DEK")) {
        jsc_secure_zero(fingerprint, strlen(fingerprint));
        free(fingerprint);
        return NULL;
    }
    if (!valid_bundle_fingerprint(fingerprint) || dek_len != 32u) {
        jsc_secure_zero(fingerprint, strlen(fingerprint));
        free(fingerprint);
        return throw_type(env, "Credential-store inputs are invalid.");
    }

    bool stored = false;
#if defined(_WIN32)
    wchar_t *target = credential_target_name(fingerprint);
    if (target) {
        CREDENTIALW credential;
        memset(&credential, 0, sizeof(credential));
        credential.Type = CRED_TYPE_GENERIC;
        credential.TargetName = target;
        credential.CredentialBlobSize = (DWORD)dek_len;
        credential.CredentialBlob = (LPBYTE)dek;
        credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
        credential.UserName = L"JSCloak";
        stored = CredWriteW(&credential, 0) ? true : false;
        jsc_secure_zero(target, (wcslen(target) + 1u) * sizeof(wchar_t));
        free(target);
    }
#elif defined(__APPLE__)
    CFMutableDictionaryRef query = keychain_query(fingerprint, false);
    CFMutableDataRef secret = CFDataCreateMutable(kCFAllocatorDefault, (CFIndex)dek_len);
    if (secret) CFDataAppendBytes(secret, dek, (CFIndex)dek_len);
    if (query && secret && CFDataGetLength(secret) == (CFIndex)dek_len) {
        CFDictionarySetValue(query, kSecValueData, secret);
        OSStatus status = SecItemAdd(query, NULL);
        if (status == errSecDuplicateItem) {
            CFDictionaryRemoveValue(query, kSecValueData);
            CFMutableDictionaryRef update = CFDictionaryCreateMutable(
                kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
            if (update) {
                CFDictionarySetValue(update, kSecValueData, secret);
                status = SecItemUpdate(query, update);
                CFRelease(update);
            }
        }
        stored = status == errSecSuccess;
    }
    if (query) CFDictionaryRemoveValue(query, kSecValueData);
    if (secret) {
        UInt8 *secret_bytes = CFDataGetMutableBytePtr(secret);
        CFIndex secret_length = CFDataGetLength(secret);
        if (secret_bytes && secret_length > 0) jsc_secure_zero(secret_bytes, (size_t)secret_length);
        CFRelease(secret);
    }
    if (query) CFRelease(query);
#endif
    jsc_secure_zero(fingerprint, strlen(fingerprint));
    free(fingerprint);
    return make_boolean(env, stored);
}

static napi_value credential_store_get(napi_env env, napi_callback_info info) {
    napi_value argv[1];
    size_t argc = 1;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 1)
        return throw_type(env, "credentialStoreGet expects a bundle fingerprint.");
    char *fingerprint = NULL;
    if (!get_utf8_string(env, argv[0], &fingerprint, 64u)) return NULL;
    if (!valid_bundle_fingerprint(fingerprint)) {
        jsc_secure_zero(fingerprint, strlen(fingerprint));
        free(fingerprint);
        return throw_type(env, "Credential-store fingerprint is invalid.");
    }

    napi_value result = NULL;
#if defined(_WIN32)
    wchar_t *target = credential_target_name(fingerprint);
    if (target) {
        PCREDENTIALW credential = NULL;
        if (CredReadW(target, CRED_TYPE_GENERIC, 0, &credential)) {
            if (credential->CredentialBlobSize == 32u && credential->CredentialBlob != NULL) {
                uint8_t *output = NULL;
                result = make_buffer(env, 32u, &output);
                if (!result) {
                    if (credential->CredentialBlobSize > 0) {
                        jsc_secure_zero(credential->CredentialBlob, credential->CredentialBlobSize);
                    }
                    CredFree(credential);
                    jsc_secure_zero(target, (wcslen(target) + 1u) * sizeof(wchar_t));
                    free(target);
                    jsc_secure_zero(fingerprint, strlen(fingerprint));
                    free(fingerprint);
                    return NULL;
                }
                memcpy(output, credential->CredentialBlob, 32u);
            }
            if (credential->CredentialBlob != NULL && credential->CredentialBlobSize > 0) {
                jsc_secure_zero(credential->CredentialBlob, credential->CredentialBlobSize);
            }
            CredFree(credential);
        } else if (GetLastError() != ERROR_NOT_FOUND) {
            jsc_secure_zero(target, (wcslen(target) + 1u) * sizeof(wchar_t));
            free(target);
            jsc_secure_zero(fingerprint, strlen(fingerprint));
            free(fingerprint);
            return throw_error(env, "Windows Credential Manager could not read the protected key.");
        }
        jsc_secure_zero(target, (wcslen(target) + 1u) * sizeof(wchar_t));
        free(target);
    }
#elif defined(__APPLE__)
    CFMutableDictionaryRef query = keychain_query(fingerprint, true);
    if (query) {
        CFTypeRef data = NULL;
        OSStatus status = SecItemCopyMatching(query, &data);
        if (status == errSecSuccess && data && CFGetTypeID(data) == CFDataGetTypeID()) {
            CFIndex length = CFDataGetLength((CFDataRef)data);
            if (length == 32) {
                uint8_t *output = NULL;
                result = make_buffer(env, 32u, &output);
                if (!result) {
                    CFRelease(data);
                    CFRelease(query);
                    jsc_secure_zero(fingerprint, strlen(fingerprint));
                    free(fingerprint);
                    return NULL;
                }
                memcpy(output, CFDataGetBytePtr((CFDataRef)data), 32u);
            }
        } else if (status != errSecItemNotFound) {
            if (data) CFRelease(data);
            CFRelease(query);
            jsc_secure_zero(fingerprint, strlen(fingerprint));
            free(fingerprint);
            return throw_error(env, "macOS Keychain could not read the protected key.");
        }
        if (data) CFRelease(data);
        CFRelease(query);
    }
#endif
    jsc_secure_zero(fingerprint, strlen(fingerprint));
    free(fingerprint);
    if (result) return result;
    napi_get_null(env, &result);
    return result;
}

static napi_value credential_store_delete(napi_env env, napi_callback_info info) {
    napi_value argv[1];
    size_t argc = 1;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 1)
        return throw_type(env, "credentialStoreDelete expects a bundle fingerprint.");
    char *fingerprint = NULL;
    if (!get_utf8_string(env, argv[0], &fingerprint, 64u)) return NULL;
    if (!valid_bundle_fingerprint(fingerprint)) {
        jsc_secure_zero(fingerprint, strlen(fingerprint));
        free(fingerprint);
        return throw_type(env, "Credential-store fingerprint is invalid.");
    }

    bool deleted = false;
#if defined(_WIN32)
    wchar_t *target = credential_target_name(fingerprint);
    if (target) {
        deleted = CredDeleteW(target, CRED_TYPE_GENERIC, 0) ? true : false;
        if (!deleted && GetLastError() == ERROR_NOT_FOUND) deleted = false;
        jsc_secure_zero(target, (wcslen(target) + 1u) * sizeof(wchar_t));
        free(target);
    }
#elif defined(__APPLE__)
    CFMutableDictionaryRef query = keychain_query(fingerprint, false);
    if (query) {
        OSStatus status = SecItemDelete(query);
        deleted = status == errSecSuccess;
        CFRelease(query);
    }
#endif
    jsc_secure_zero(fingerprint, strlen(fingerprint));
    free(fingerprint);
    return make_boolean(env, deleted);
}


static napi_value init(napi_env env, napi_value exports) {
    napi_property_descriptor properties[] = {
        { "aeadEncrypt", NULL, aead_encrypt, NULL, NULL, NULL, napi_default, NULL },
        { "aeadDecrypt", NULL, aead_decrypt, NULL, NULL, NULL, napi_default, NULL },
        { "argon2id", NULL, argon2id, NULL, NULL, NULL, napi_default, NULL },
        { "hpkeSeal", NULL, hpke_seal, NULL, NULL, NULL, napi_default, NULL },
        { "hpkeOpen", NULL, hpke_open, NULL, NULL, NULL, napi_default, NULL },
        { "x25519Public", NULL, x25519_public, NULL, NULL, NULL, napi_default, NULL },
        { "wipe", NULL, wipe_buffer, NULL, NULL, NULL, napi_default, NULL },
        { "credentialStoreSet", NULL, credential_store_set, NULL, NULL, NULL, napi_default, NULL },
        { "credentialStoreGet", NULL, credential_store_get, NULL, NULL, NULL, napi_default, NULL },
        { "credentialStoreDelete", NULL, credential_store_delete, NULL, NULL, NULL, napi_default, NULL },
    };
    if (napi_define_properties(env, exports,
            sizeof(properties) / sizeof(properties[0]), properties) != napi_ok)
        return throw_error(env, "Unable to register crypto provider methods.");
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
