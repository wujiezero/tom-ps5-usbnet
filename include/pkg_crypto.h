/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PKG_CRYPTO_H
#define PKG_CRYPTO_H
/* What a package header is checked with: SHA3-256 over the header bytes, the two CRC-32s
 * the ZIP and Rust tooling use, and the RSA-3072 "encryption" whose result the console
 * reads as the metadata signature. The console has no crypto library to link, so these
 * primitives live in src/pkg_crypto.c and run the same on the host and on the PS5. */
#include <stddef.h>
#include <stdint.h>

/* SHA3-256: Keccak-f[1600], rate 136 bytes, 0x06 domain separation. Incremental calls
 * may split the input anywhere; the digest is the same as the one-shot call's. */
#define PKG_SHA3_BYTES 32
#define PKG_SHA3_RATE 136
struct pkg_sha3 {
    uint64_t state[25];
    uint8_t block[PKG_SHA3_RATE];       /* one rate block, 136 bytes */
    size_t used;                        /* bytes buffered in block */
};

void pkg_sha3_init(struct pkg_sha3 *s);
void pkg_sha3_update(struct pkg_sha3 *s, const void *data, size_t len);
void pkg_sha3_final(struct pkg_sha3 *s, uint8_t out[PKG_SHA3_BYTES]);
void pkg_sha3_256(const void *data, size_t len, uint8_t out[PKG_SHA3_BYTES]);

/* Reflected CRC-32 with the usual init and final xor of 0xFFFFFFFF: IEEE (ZIP members,
 * zlib, Rust's crc32fast) and Castagnoli (SSE4.2, Rust's crc32c). */
uint32_t pkg_crc32(const void *data, size_t len);
uint32_t pkg_crc32c(const void *data, size_t len);

/* RSA "PKCS#1 v1.5 encryption" of a header digest: out = EM ^ 65537 mod n, written as
 * exactly modulus_len big-endian bytes. EM is 00 02 FF..FF 00 || message, so a message
 * needs 11 bytes of room less than the modulus. 0 on success, -1 on arguments that cannot
 * make a block. The padding is fixed, not random: an identically built package stays
 * byte-identical. */
#define PKG_RSA_MAX_BYTES 384
int pkg_rsa_pkcs1_encrypt(const uint8_t *modulus, size_t modulus_len, const uint8_t *message,
                          size_t message_len, uint8_t out[PKG_RSA_MAX_BYTES]);

/* The PS5 metadata RSA-3072 public modulus: 384 big-endian bytes, never NULL. */
const uint8_t *pkg_ps5_metadata_modulus(size_t *len);
#endif
