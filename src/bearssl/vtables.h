#pragma once

#include "bearssl.h" // IWYU pragma: export

/*
 * The first field of each context is its vtable pointer. Keep the public
 * concrete functions and adapt the context at the class boundary. Casting
 * the function pointer itself would make the indirect call undefined.
 */
#define BR_HASH_VTABLE(name, desc)                                                                         \
        static void name ## _vt_init(const br_hash_class * *ctx) {                                         \
          name ## _init((name ## _context*) ctx);                                                          \
        }                                                                                                  \
        static void name ## _vt_update(const br_hash_class * *ctx, const void *buf, size_t len) {          \
          name ## _update((name ## _context*) ctx, buf, len);                                              \
        }                                                                                                  \
        static void name ## _vt_out(const br_hash_class* const *ctx, void *out) {                          \
          name ## _out((const name ## _context*) ctx, out);                                                \
        }                                                                                                  \
        static uint64_t name ## _vt_state(const br_hash_class* const *ctx, void *out) {                    \
          return name ## _state((const name ## _context*) ctx, out);                                       \
        }                                                                                                  \
        static void name ## _vt_set_state(const br_hash_class * *ctx, const void *state, uint64_t count) { \
          name ## _set_state((name ## _context*) ctx, state, count);                                       \
        }                                                                                                  \
        const br_hash_class name ## _vtable = {                                                            \
          sizeof(name ## _context), desc, name ## _vt_init, name ## _vt_update,                            \
          name ## _vt_out, name ## _vt_state, name ## _vt_set_state                                        \
        }

#define BR_PRNG_VTABLE(name)                                                                                         \
        static void name ## _vt_init(const br_prng_class * *ctx, const void *params, const void *seed, size_t len) { \
          name ## _init((name ## _context*) ctx, params, seed, len);                                                 \
        }                                                                                                            \
        static void name ## _vt_generate(const br_prng_class * *ctx, void *out, size_t len) {                        \
          name ## _generate((name ## _context*) ctx, out, len);                                                      \
        }                                                                                                            \
        static void name ## _vt_update(const br_prng_class * *ctx, const void *seed, size_t len) {                   \
          name ## _update((name ## _context*) ctx, seed, len);                                                       \
        }                                                                                                            \
        const br_prng_class name ## _vtable = {                                                                      \
          sizeof(name ## _context), name ## _vt_init, name ## _vt_generate, name ## _vt_update                       \
        }

#define BR_BLOCK_INIT(name, cls)                                                      \
        static void name ## _vt_init(const cls * *ctx, const void *key, size_t len) { \
          name ## _init((name ## _keys*) ctx, key, len);                              \
        }

#define BR_CBC_VTABLE(name, cls, size, log_size)                                               \
        BR_BLOCK_INIT(name, cls)                                                               \
        static void name ## _vt_run(const cls* const *ctx, void *iv, void *data, size_t len) { \
          name ## _run((const name ## _keys*) ctx, iv, data, len);                             \
        }                                                                                      \
        const cls name ## _vtable = {                                                          \
          sizeof(name ## _keys), size, log_size, name ## _vt_init, name ## _vt_run             \
        }

#define BR_CTR_VTABLE(name)                                                                   \
        BR_BLOCK_INIT(name, br_block_ctr_class)                                               \
        static uint32_t name ## _vt_run(const br_block_ctr_class* const *ctx, const void *iv, \
                                        uint32_t counter, void *data, size_t len) {           \
          return name ## _run((const name ## _keys*) ctx, iv, counter, data, len);            \
        }                                                                                     \
        const br_block_ctr_class name ## _vtable = {                                          \
          sizeof(name ## _keys), 16, 4, name ## _vt_init, name ## _vt_run                     \
        }

#define BR_CTRCBC_VTABLE(name)                                                                                          \
        BR_BLOCK_INIT(name, br_block_ctrcbc_class)                                                                      \
        static void name ## _vt_encrypt(const br_block_ctrcbc_class* const *ctx, void *ctr,                             \
                                        void *mac, void *data, size_t len) {                                            \
          name ## _encrypt((const name ## _keys*) ctx, ctr, mac, data, len);                                            \
        }                                                                                                               \
        static void name ## _vt_decrypt(const br_block_ctrcbc_class* const *ctx, void *ctr,                             \
                                        void *mac, void *data, size_t len) {                                            \
          name ## _decrypt((const name ## _keys*) ctx, ctr, mac, data, len);                                            \
        }                                                                                                               \
        static void name ## _vt_ctr(const br_block_ctrcbc_class* const *ctx, void *ctr, void *data, size_t len) {       \
          name ## _ctr((const name ## _keys*) ctx, ctr, data, len);                                                     \
        }                                                                                                               \
        static void name ## _vt_mac(const br_block_ctrcbc_class* const *ctx, void *mac, const void *data, size_t len) { \
          name ## _mac((const name ## _keys*) ctx, mac, data, len);                                                     \
        }                                                                                                               \
        const br_block_ctrcbc_class name ## _vtable = {                                                                 \
          sizeof(name ## _keys), 16, 4, name ## _vt_init, name ## _vt_encrypt,                                          \
          name ## _vt_decrypt, name ## _vt_ctr, name ## _vt_mac                                                         \
        }

#define BR_AEAD_VTABLE(name)                                                                               \
        static void name ## _vt_reset(const br_aead_class * *ctx, const void *iv, size_t len) {            \
          name ## _reset((name ## _context*) ctx, iv, len);                                                \
        }                                                                                                  \
        static void name ## _vt_aad(const br_aead_class * *ctx, const void *data, size_t len) {            \
          name ## _aad_inject((name ## _context*) ctx, data, len);                                         \
        }                                                                                                  \
        static void name ## _vt_flip(const br_aead_class * *ctx) {                                         \
          name ## _flip((name ## _context*) ctx);                                                          \
        }                                                                                                  \
        static void name ## _vt_run(const br_aead_class * *ctx, int enc, void *data, size_t len) {         \
          name ## _run((name ## _context*) ctx, enc, data, len);                                           \
        }                                                                                                  \
        static void name ## _vt_get(const br_aead_class * *ctx, void *tag) {                               \
          name ## _get_tag((name ## _context*) ctx, tag);                                                  \
        }                                                                                                  \
        static uint32_t name ## _vt_check(const br_aead_class * *ctx, const void *tag) {                   \
          return name ## _check_tag((name ## _context*) ctx, tag);                                         \
        }                                                                                                  \
        static void name ## _vt_get_trunc(const br_aead_class * *ctx, void *tag, size_t len) {             \
          name ## _get_tag_trunc((name ## _context*) ctx, tag, len);                                       \
        }                                                                                                  \
        static uint32_t name ## _vt_check_trunc(const br_aead_class * *ctx, const void *tag, size_t len) { \
          return name ## _check_tag_trunc((name ## _context*) ctx, tag, len);                              \
        }                                                                                                  \
        const br_aead_class name ## _vtable = {                                                            \
          16, name ## _vt_reset, name ## _vt_aad, name ## _vt_flip, name ## _vt_run,                       \
          name ## _vt_get, name ## _vt_check, name ## _vt_get_trunc, name ## _vt_check_trunc               \
        }
