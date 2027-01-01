// Exercise BearSSL's class callbacks through their declared types and put
// wire integers at odd offsets. UBSan checks both call types and alignment.
#include "iwtests.h"
#include <stddef.h>
#include <stdint.h>
#include "bearssl/bearssl_hash.h"
#include "bearssl/bearssl_ssl.h"
#include "bearssl/inner.h"

static void test_unaligned_io(void) {
  _Alignas(uint64_t) unsigned char buf[10] = { 0 };
  unsigned char *p = buf + 1;
  br_enc16le(p, 0x1234);
  IW_TEST_ASSERT_EQUAL(br_dec16be(p), 0x3412);
  br_enc16be(p, 0x1234);
  IW_TEST_ASSERT_EQUAL(br_dec16le(p), 0x3412);
  br_enc32le(p, 0x12345678);
  IW_TEST_ASSERT_EQUAL(br_dec32be(p), 0x78563412);
  br_enc32be(p, 0x12345678);
  IW_TEST_ASSERT_EQUAL(br_dec32le(p), 0x78563412);
  br_enc64le(p, 0x0123456789abcdefULL);
  IW_TEST_ASSERT_EQUAL(br_dec64be(p), 0xefcdab8967452301ULL);
  br_enc64be(p, 0x0123456789abcdefULL);
  IW_TEST_ASSERT_EQUAL(br_dec64le(p), 0xefcdab8967452301ULL);
  IW_TEST_ASSERT(buf[0] == 0 && buf[9] == 0);
}

static void test_clear_record(void) {
  br_sslrec_out_clear_context ctx = { &br_sslrec_out_clear_vtable };
  size_t start = 5, end = 20000;
  ctx.vtable->max_plaintext(&ctx.vtable, &start, &end);
  IW_TEST_ASSERT_EQUAL(end - start, 16384);
  unsigned char buf[6] = { 0, 0, 0, 0, 0, 'x' };
  size_t len = 1;
  IW_TEST_ASSERT(ctx.vtable->encrypt(&ctx.vtable, 22, 0x0303, buf + 5, &len) == buf);
  IW_TEST_ASSERT_EQUAL(len, sizeof(buf));
  IW_TEST_ASSERT_MEM_EQUAL(buf, "\x16\x03\x03\x00\x01x", sizeof(buf));
}

static void test_hash_callbacks(void) {
  static const br_hash_class* const hashes[] = {
    &br_md5_vtable, &br_sha1_vtable, &br_md5sha1_vtable, &br_sha224_vtable,
    &br_sha256_vtable, &br_sha384_vtable, &br_sha512_vtable
  };
  unsigned char block[128] = { 0 }, state[64], expected[64], actual[64];
  for (size_t i = 0; i < sizeof(hashes) / sizeof(*hashes); ++i) {
    const br_hash_class *h = hashes[i];
    br_hash_compat_context a, b;
    h->init(&a.vtable);
    IW_TEST_ASSERT(a.vtable == h);
    h->update(&a.vtable, block, sizeof(block));
    uint64_t count = h->state(&a.vtable, state);
    IW_TEST_ASSERT_EQUAL(count, sizeof(block));
    h->init(&b.vtable);
    h->set_state(&b.vtable, state, count);
    h->out(&a.vtable, expected);
    h->out(&b.vtable, actual);
    IW_TEST_ASSERT_MEM_EQUAL(actual, expected, br_digest_size(h));
  }
}

int main(int argc, char *argv[]) {
  static const struct iw_test_case cases[] = {
    IW_TEST_CASE(test_unaligned_io),
    IW_TEST_CASE(test_clear_record),
    IW_TEST_CASE(test_hash_callbacks),
  };
  return iw_test_run(argc, argv, IW_TEST_SUITE("bearssl", cases, 0, 0));
}
