/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Known-answer tests: the published SHA3-256 vectors, the CRC catalogue check values, and
 * the RSA vectors from the reference crate's own tests (rsa.rs). The RSA expectations were
 * recomputed with Python's pow(message, 65537, modulus), so a bug in the limb arithmetic
 * cannot agree with itself. */
#include "pkg_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "test_pkg_crypto: %s, line %d\n", #condition, __LINE__); exit(1); } } while (0)

/* The longest expected value is a 384-byte RSA block. */
#define HEX_BYTES (2 * PKG_RSA_MAX_BYTES + 1)

static void hex_of(const uint8_t *bytes, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; i++) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 0x0f];
    }
    out[2 * len] = '\0';
}

/* A mismatch prints both strings: for the RSA vectors that is the whole diagnosis. */
static void expect_hex(const char *what, const uint8_t *got, size_t len, const char *want)
{
    char hex[HEX_BYTES];

    CHECK(len <= PKG_RSA_MAX_BYTES);
    hex_of(got, len, hex);
    if (strcmp(hex, want) != 0) {
        fprintf(stderr, "test_pkg_crypto: %s\n  got  %s\n  want %s\n", what, hex, want);
        exit(1);
    }
}

/* A 32-bit LCG, so the test can name exactly the bytes Python was asked to encrypt. */
static uint32_t lcg_next(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return (*state >> 24) & 0xffu;
}

static void lcg_fill(uint8_t *out, size_t len, uint32_t seed)
{
    uint32_t state = seed;
    size_t i;

    for (i = 0; i < len; i++)
        out[i] = (uint8_t)lcg_next(&state);
}

static void test_sha3_vectors(void)
{
    static const char empty_hex[] =
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
    static const char abc_hex[] =
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
    static const char long_hex[] =
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376";
    uint8_t out[PKG_SHA3_BYTES];

    pkg_sha3_256("", 0, out);
    expect_hex("sha3-256 of the empty message", out, sizeof out, empty_hex);
    pkg_sha3_256(NULL, 0, out);
    expect_hex("sha3-256 of NULL with length 0", out, sizeof out, empty_hex);
    pkg_sha3_256("abc", 3, out);
    expect_hex("sha3-256 of \"abc\"", out, sizeof out, abc_hex);
    pkg_sha3_256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    expect_hex("sha3-256 of the 56-byte example", out, sizeof out, long_hex);
}

/* The 1,000,000-'a' vector, fed in awkward chunk sizes to exercise the buffer refills. */
static void test_sha3_million(void)
{
    static const size_t chunks[] = {1, 3, 7, 13, 97, 136, 137, 251, 509};
    static const char want[] = "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1";
    uint8_t out[PKG_SHA3_BYTES], block[1024];
    struct pkg_sha3 hash;
    size_t fed = 0, next = 0;

    memset(block, 'a', sizeof block);
    pkg_sha3_init(&hash);
    while (fed < 1000000) {
        size_t take = chunks[next++ % (sizeof chunks / sizeof chunks[0])];

        if (take > 1000000 - fed)
            take = 1000000 - fed;
        pkg_sha3_update(&hash, block, take);
        fed += take;
    }
    pkg_sha3_final(&hash, out);
    expect_hex("sha3-256 of 1,000,000 'a' in odd chunks", out, sizeof out, want);
}

/* Every split of every length 0..500 must give the one-shot digest. */
static void test_sha3_incremental(void)
{
    uint8_t data[501], one_shot[PKG_SHA3_BYTES], piecewise[PKG_SHA3_BYTES];
    struct pkg_sha3 hash;
    uint32_t state = 0x13579bdfu;
    size_t len, at, split;

    lcg_fill(data, sizeof data, 0x2468ace0u);
    for (len = 0; len <= sizeof data; len++) {
        pkg_sha3_256(data, len, one_shot);
        pkg_sha3_init(&hash);
        pkg_sha3_update(&hash, NULL, 0);        /* an empty update must change nothing */
        at = 0;
        while (at < len) {
            split = 1 + lcg_next(&state) % 71;
            if (split > len - at)
                split = len - at;
            pkg_sha3_update(&hash, data + at, split);
            at += split;
        }
        pkg_sha3_final(&hash, piecewise);
        CHECK(memcmp(one_shot, piecewise, sizeof one_shot) == 0);
    }
}

static void test_crc(void)
{
    uint8_t bytes[256];
    size_t i;

    for (i = 0; i < sizeof bytes; i++)
        bytes[i] = (uint8_t)i;
    CHECK(pkg_crc32("123456789", 9) == 0xcbf43926u);     /* the CRC catalogue check value */
    CHECK(pkg_crc32c("123456789", 9) == 0xe3069283u);
    CHECK(pkg_crc32(bytes, sizeof bytes) == 0x29058c73u);    /* the 0..255 byte range */
    CHECK(pkg_crc32c(bytes, sizeof bytes) == 0x9c44184bu);
    CHECK(pkg_crc32(NULL, 0) == 0);                     /* init xor final: 0 bytes give 0 */
    CHECK(pkg_crc32c(NULL, 0) == 0);
}

static void test_rsa_vectors(void)
{
    static const char digest_hex[] =
        "43c644ee5d4d2989aa602457e2a368486f1f90c659d7505b8d14dd9a81fdd4c2ff6a84691562e067"
        "960a1f00ec05d985b4e786cf6b8045021ce2624daba3cbb51f0d16279a6a7f942c2b4a75cfbf1975"
        "c44f1c615b3f32f643f2c38ba96ce5eaeba8aa4bd383bb0f5828e930c96ea0a7117d52df69256157"
        "b393f84f48a51c6b4613d603be6faa6da93abb17776d0df8cc845db02bf0c1343c6a29b292ed086b"
        "7bc10076c1055b52df14adc52c647184db41e0117a52a330f56db832a7073a0089d64016a0d436ba"
        "e711b4ef7ded932b1237238ce5fc742bf7cacccdcecc6472b6b2bd005ef20622db9b68ad56676c55"
        "9afd3975f32272c24684f5b08774dcaef7a371033495f864755af0b6320d23c56fbc239c5198687b"
        "eee22602b2a68c7e8ad25bced42eeeb486936dc7a8521f9e45284d96db7f04c51c498ba01095900b"
        "dbee9bb07bf5b56e7e07cae48feb38cc9c2d5cd9319d5d38e0ce4837bb6ef781857a9e152ef32b4f"
        "1cc2e2654bb26ac14731fbbcfc8a1cd2696491e3100179a2";
    static const char text_hex[] =
        "2b32ea134a812ae8c5e0445dff3c594c900b755c73263032df80443aee91dee4178176a69c08eece"
        "658a4c2e61bbd4f95ff58268b4b4618cff7cb5c78d2545cdfbddea66687a137e54f5fd466d89fbb9"
        "1dea1aaa7683540bb7f4e7a55454ea2746dfbbcf055c07897f01838951baa432f36bb2ebb68120e6"
        "c93df86090dc74eb0597acfd4c6a45ca71f828ef4b4fd346de0c8c093350f3891cb893938733f083"
        "ad6f23e29d5761f02f9afca4d5a59a4bc202b23a64d197ad6397105bd48fb260d34f69e15e5a8c16"
        "33dd8198e5571f78d2f57918484f3370e2fd12d0cb0509f9385fe22427e11c87e5333d9c7935445e"
        "486a21aa5ce9583aa307dc37c9a34fccaa6dbf9c95da0fe62b268c4e4667c2befb090c18ef205bc4"
        "e78a074faa3ad1bce281ffe1ef21b653f73947994a9bc16658a2c12917ec74029c8b58770be29973"
        "eaf81e04a936fd7cf7a382e2ff31d28f931dfda6ed45a0cf703e22f10dedd951cbb343eee7bef704"
        "92ea5a1439236081ff33a0666fd1f09578417de86b33d9c9";
    static const char lcg_hex[] =
        "3dbd6ee3406a4438c2d9932413967e61da02b0c98a7060040e876b2b549d21112242e1308b582c5f"
        "c681c449ac4ef756ad9527a1070be24e1d1d4a547f2f538af265438620374a794e3178a27f5c8ee6"
        "ad7d9734b2b41c9a17f1b73d11c1d636b5737fb2fe269018c3579eb954246bc92d5bbb4494ced67e"
        "21bdaa7da59aad2a7b11c8f6fd26c0542baadf95667ab4b4a2b3e84f1c52c6de20209773f0c68e1b"
        "b8e2c28dde4a3858fe9aefff2054afc657ecfe81f93c6e9bc73f6b39992d806ffa574ac7de399736"
        "66d8d6a116d00d3d69b36c54e4849c7df8220a55949ea2946fd1585ecfa9c81d4c665b89f8cbea58"
        "0c925883da5e468aeb463508d9567d7612e4eb5df2517899abc2e076d928ab313cc8ee50c243f9da"
        "bd9cf6f99427e9edfc946230f3fd2421322331801b271836fca987dba6b6f55ecefd9e094e12966a"
        "a479d14a0ac854195c4efd263a9bdd9a4923d6e478d298f0dc94e8d8970a5feef83a224e87462cbf"
        "c9cd685660bc78284317a81a1f7473822ff575c4832b2b73";
    static const char long_hex[] =
        "1b1b9e971e0ab51f8b2971fd505a102fd73a64bcf2228c92daa54bac67faf20238a1c2dda2dc903f"
        "a6010ae7c4f19b4ae87d8486c46f591a6f4ae5ea824dadafb8680b48213b195538e195ded97da94b"
        "bdb4507f5a77099a91db3f155ea5dcfead36be8407dc04d29a349dbc73ee279fd2e259befc90f264"
        "06b993b2e455ee272823979304894413341c865700692914528096068491ab00d8fed2f8f8ec40fc"
        "5c3277cf199c5a469e4211f2d0c2a029019f1d68e4269e1d43b98d3e5cfd0112ee9a8e5671a1670f"
        "a5d2fcfc0e7b47b8718a67dbcc71b40a23d6b6228c84cf34eb46d46b07338170234655859c9c8ca1"
        "3ee15ba35176140e5922f79bf56cf9f7d042ed449b55e12619dd5b813db77067959c1681bd6709ef"
        "fb9fa876f9a6ab0c20aba64eb2bbaca3d047557383bdb40291494949d2fa877eb1e2e0be79e78c14"
        "b20435a243c50b64a8b0256f9e651d2f882dec6a4280efd241596c08022478d279e262b0e58238d9"
        "352abf9cf378e552818eceeee23b669cdad5165031fcbda3";
    static const char odd_hex[] = "0b2bfae5fc9df846c89729799a";
    uint8_t out[PKG_RSA_MAX_BYTES], message[PKG_RSA_MAX_BYTES], short_modulus[13];
    size_t len = 0, i;
    const uint8_t *modulus;

    modulus = pkg_ps5_metadata_modulus(&len);
    CHECK(modulus != NULL);
    CHECK(len == PKG_RSA_MAX_BYTES);

    for (i = 0; i < 32; i++)
        message[i] = (uint8_t)i;
    CHECK(pkg_rsa_pkcs1_encrypt(modulus, len, message, 32, out) == 0);
    expect_hex("PKCS#1 encryption of the 0..31 digest", out, len, digest_hex);

    CHECK(pkg_rsa_pkcs1_encrypt(modulus, len, (const uint8_t *)"0123456789abcdef", 16, out) == 0);
    expect_hex("PKCS#1 encryption of \"0123456789abcdef\"", out, len, text_hex);

    lcg_fill(message, 32, 0x12345678u);
    CHECK(pkg_rsa_pkcs1_encrypt(modulus, len, message, 32, out) == 0);
    expect_hex("PKCS#1 encryption of 32 LCG bytes", out, len, lcg_hex);

    lcg_fill(message, 100, 0x9e3779b9u);
    CHECK(pkg_rsa_pkcs1_encrypt(modulus, len, message, 100, out) == 0);
    expect_hex("PKCS#1 encryption of 100 LCG bytes", out, len, long_hex);

    /* A 13-byte modulus (not a multiple of 8) pins the limb packing and the output length:
     * the block is 13 bytes and everything past it stays untouched. */
    memset(short_modulus, 0xff, sizeof short_modulus);
    message[0] = 0xde;
    message[1] = 0xad;
    memset(out, 0xa5, sizeof out);
    CHECK(pkg_rsa_pkcs1_encrypt(short_modulus, sizeof short_modulus, message, 2, out) == 0);
    expect_hex("PKCS#1 encryption under a 13-byte modulus", out, sizeof short_modulus, odd_hex);
    for (i = sizeof short_modulus; i < sizeof out; i++)
        CHECK(out[i] == 0xa5);
}

static void test_rsa_arguments(void)
{
    uint8_t out[PKG_RSA_MAX_BYTES], message[PKG_RSA_MAX_BYTES];
    const uint8_t *modulus = pkg_ps5_metadata_modulus(NULL);
    size_t len = PKG_RSA_MAX_BYTES;

    CHECK(modulus != NULL);
    memset(message, 0x5a, sizeof message);
    memset(out, 0, sizeof out);
    CHECK(pkg_rsa_pkcs1_encrypt(modulus, 10, message, 0, out) == -1);            /* no PS room */
    CHECK(pkg_rsa_pkcs1_encrypt(modulus, len + 1, message, 0, out) == -1);       /* too long */
    CHECK(pkg_rsa_pkcs1_encrypt(NULL, len, message, 16, out) == -1);
    CHECK(pkg_rsa_pkcs1_encrypt(modulus, len, message, len - 10, out) == -1);    /* one byte over */
    CHECK(pkg_rsa_pkcs1_encrypt(modulus, len, message, len - 9, out) == -1);
    CHECK(pkg_rsa_pkcs1_encrypt(modulus, len, message, len - 11, out) == 0);     /* exactly full */
}

int main(void)
{
    test_sha3_vectors();
    test_sha3_million();
    test_sha3_incremental();
    test_crc();
    test_rsa_vectors();
    test_rsa_arguments();
    puts("pkg_crypto: SHA3-256 KATs and splits, CRC-32/CRC-32C checks, RSA-3072 vectors OK");
    return 0;
}
