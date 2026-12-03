/* SPDX-License-Identifier: GPL-3.0-or-later */
/* See pkg_crypto.h. Nothing here is invented: Keccak-f[1600] follows the reference round
 * tables, and the RSA limb arithmetic is a faithful port of ps5upload-fpkg's rsa.rs
 * (from_be/to_be/cmp/sub_assign/add_mod/double_mod/mul_mod/pow_mod), because the console
 * only ever needs the public half of one 3072-bit key and a few hundred lines of schoolbook
 * arithmetic are cheaper than another dependency. */
#include "pkg_crypto.h"

#include <string.h>

#define SHA3_ROUNDS 24

static const uint64_t sha3_round_constants[SHA3_ROUNDS] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull,
    0x000000000000808bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
    0x000000000000008aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull, 0x8000000000008003ull,
    0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800aull, 0x800000008000000aull,
    0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull,
};

/* rho's rotation amounts and pi's lane order, walked together; no amount is 0. */
static const unsigned sha3_rotations[SHA3_ROUNDS] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
};
static const unsigned sha3_lanes[SHA3_ROUNDS] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

static uint64_t rotl64(uint64_t value, unsigned bits)
{
    return (value << bits) | (value >> (64 - bits));
}

/* keccak-f[1600]: theta, rho, pi, chi, iota, 24 rounds. */
static void sha3_permute(uint64_t state[25])
{
    uint64_t column[5], carry;
    int round, i, j;

    for (round = 0; round < SHA3_ROUNDS; round++) {
        for (i = 0; i < 5; i++)
            column[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        for (i = 0; i < 5; i++) {
            carry = column[(i + 4) % 5] ^ rotl64(column[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5)
                state[j + i] ^= carry;
        }
        carry = state[1];
        for (i = 0; i < SHA3_ROUNDS; i++) {
            j = (int)sha3_lanes[i];
            column[0] = state[j];
            state[j] = rotl64(carry, sha3_rotations[i]);
            carry = column[0];
        }
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++)
                column[i] = state[j + i];
            for (i = 0; i < 5; i++)
                state[j + i] ^= (~column[(i + 1) % 5]) & column[(i + 2) % 5];
        }
        state[0] ^= sha3_round_constants[round];
    }
}

/* XOR one full rate block into the state -- lanes are little-endian -- and permute it. */
static void sha3_absorb(struct pkg_sha3 *s, const uint8_t *bytes)
{
    size_t i;

    for (i = 0; i < PKG_SHA3_RATE; i++)
        s->state[i / 8] ^= (uint64_t)bytes[i] << (8 * (i % 8));
    sha3_permute(s->state);
    s->used = 0;
}

void pkg_sha3_init(struct pkg_sha3 *s)
{
    memset(s, 0, sizeof *s);
}

void pkg_sha3_update(struct pkg_sha3 *s, const void *data, size_t len)
{
    const uint8_t *bytes = data;

    while (len > 0) {
        size_t take = PKG_SHA3_RATE - s->used;

        if (take > len)
            take = len;
        memcpy(s->block + s->used, bytes, take);
        s->used += take;
        bytes += take;
        len -= take;
        if (s->used == PKG_SHA3_RATE)
            sha3_absorb(s, s->block);
    }
}

void pkg_sha3_final(struct pkg_sha3 *s, uint8_t out[PKG_SHA3_BYTES])
{
    size_t i;

    /* The tail, then pad10*1 with the SHA3 domain separator: 0x06 after the tail and 0x80
     * in the last rate byte (the same byte when the tail fills 135 of 136). Both are XORed
     * into the state, so stale bytes past `used` can never leak into the digest. */
    for (i = 0; i < s->used; i++)
        s->state[i / 8] ^= (uint64_t)s->block[i] << (8 * (i % 8));
    s->state[s->used / 8] ^= (uint64_t)0x06u << (8 * (s->used % 8));
    s->state[(PKG_SHA3_RATE - 1) / 8] ^= (uint64_t)0x80u << (8 * ((PKG_SHA3_RATE - 1) % 8));
    sha3_permute(s->state);
    for (i = 0; i < PKG_SHA3_BYTES; i++)
        out[i] = (uint8_t)(s->state[i / 8] >> (8 * (i % 8)));
}

void pkg_sha3_256(const void *data, size_t len, uint8_t out[PKG_SHA3_BYTES])
{
    struct pkg_sha3 s;

    pkg_sha3_init(&s);
    pkg_sha3_update(&s, data, len);
    pkg_sha3_final(&s, out);
}

/* Reflected CRC-32 tables: bit 0 is the next input bit, so the register shifts right and
 * the table index is its low byte. One per polynomial, built at compile time to keep the
 * one-shot path free of lazy initialisation (the payload is multi-threaded). */
static const uint32_t crc32_ieee_table[256] = {
    0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu,
    0xe963a535u, 0x9e6495a3u, 0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u,
    0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u, 0x1db71064u, 0x6ab020f2u,
    0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
    0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u,
    0xfa0f3d63u, 0x8d080df5u, 0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u,
    0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu, 0x35b5a8fau, 0x42b2986cu,
    0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
    0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u,
    0xcfba9599u, 0xb8bda50fu, 0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u,
    0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du, 0x76dc4190u, 0x01db7106u,
    0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
    0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du,
    0x91646c97u, 0xe6635c01u, 0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu,
    0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u, 0x65b0d9c6u, 0x12b7e950u,
    0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
    0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u,
    0xa4d1c46du, 0xd3d6f4fbu, 0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u,
    0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u, 0x5005713cu, 0x270241aau,
    0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
    0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u,
    0xb7bd5c3bu, 0xc0ba6cadu, 0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au,
    0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u, 0xe3630b12u, 0x94643b84u,
    0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
    0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu,
    0x196c3671u, 0x6e6b06e7u, 0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu,
    0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u, 0xd6d6a3e8u, 0xa1d1937eu,
    0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
    0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u,
    0x316e8eefu, 0x4669be79u, 0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u,
    0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu, 0xc5ba3bbeu, 0xb2bd0b28u,
    0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
    0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu,
    0x72076785u, 0x05005713u, 0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u,
    0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u, 0x86d3d2d4u, 0xf1d4e242u,
    0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
    0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u,
    0x616bffd3u, 0x166ccf45u, 0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u,
    0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu, 0xaed16a4au, 0xd9d65adcu,
    0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
    0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u,
    0x54de5729u, 0x23d967bfu, 0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u,
    0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du
};

static const uint32_t crc32c_table[256] = {
    0x00000000u, 0xf26b8303u, 0xe13b70f7u, 0x1350f3f4u, 0xc79a971fu, 0x35f1141cu,
    0x26a1e7e8u, 0xd4ca64ebu, 0x8ad958cfu, 0x78b2dbccu, 0x6be22838u, 0x9989ab3bu,
    0x4d43cfd0u, 0xbf284cd3u, 0xac78bf27u, 0x5e133c24u, 0x105ec76fu, 0xe235446cu,
    0xf165b798u, 0x030e349bu, 0xd7c45070u, 0x25afd373u, 0x36ff2087u, 0xc494a384u,
    0x9a879fa0u, 0x68ec1ca3u, 0x7bbcef57u, 0x89d76c54u, 0x5d1d08bfu, 0xaf768bbcu,
    0xbc267848u, 0x4e4dfb4bu, 0x20bd8edeu, 0xd2d60dddu, 0xc186fe29u, 0x33ed7d2au,
    0xe72719c1u, 0x154c9ac2u, 0x061c6936u, 0xf477ea35u, 0xaa64d611u, 0x580f5512u,
    0x4b5fa6e6u, 0xb93425e5u, 0x6dfe410eu, 0x9f95c20du, 0x8cc531f9u, 0x7eaeb2fau,
    0x30e349b1u, 0xc288cab2u, 0xd1d83946u, 0x23b3ba45u, 0xf779deaeu, 0x05125dadu,
    0x1642ae59u, 0xe4292d5au, 0xba3a117eu, 0x4851927du, 0x5b016189u, 0xa96ae28au,
    0x7da08661u, 0x8fcb0562u, 0x9c9bf696u, 0x6ef07595u, 0x417b1dbcu, 0xb3109ebfu,
    0xa0406d4bu, 0x522bee48u, 0x86e18aa3u, 0x748a09a0u, 0x67dafa54u, 0x95b17957u,
    0xcba24573u, 0x39c9c670u, 0x2a993584u, 0xd8f2b687u, 0x0c38d26cu, 0xfe53516fu,
    0xed03a29bu, 0x1f682198u, 0x5125dad3u, 0xa34e59d0u, 0xb01eaa24u, 0x42752927u,
    0x96bf4dccu, 0x64d4cecfu, 0x77843d3bu, 0x85efbe38u, 0xdbfc821cu, 0x2997011fu,
    0x3ac7f2ebu, 0xc8ac71e8u, 0x1c661503u, 0xee0d9600u, 0xfd5d65f4u, 0x0f36e6f7u,
    0x61c69362u, 0x93ad1061u, 0x80fde395u, 0x72966096u, 0xa65c047du, 0x5437877eu,
    0x4767748au, 0xb50cf789u, 0xeb1fcbadu, 0x197448aeu, 0x0a24bb5au, 0xf84f3859u,
    0x2c855cb2u, 0xdeeedfb1u, 0xcdbe2c45u, 0x3fd5af46u, 0x7198540du, 0x83f3d70eu,
    0x90a324fau, 0x62c8a7f9u, 0xb602c312u, 0x44694011u, 0x5739b3e5u, 0xa55230e6u,
    0xfb410cc2u, 0x092a8fc1u, 0x1a7a7c35u, 0xe811ff36u, 0x3cdb9bddu, 0xceb018deu,
    0xdde0eb2au, 0x2f8b6829u, 0x82f63b78u, 0x709db87bu, 0x63cd4b8fu, 0x91a6c88cu,
    0x456cac67u, 0xb7072f64u, 0xa457dc90u, 0x563c5f93u, 0x082f63b7u, 0xfa44e0b4u,
    0xe9141340u, 0x1b7f9043u, 0xcfb5f4a8u, 0x3dde77abu, 0x2e8e845fu, 0xdce5075cu,
    0x92a8fc17u, 0x60c37f14u, 0x73938ce0u, 0x81f80fe3u, 0x55326b08u, 0xa759e80bu,
    0xb4091bffu, 0x466298fcu, 0x1871a4d8u, 0xea1a27dbu, 0xf94ad42fu, 0x0b21572cu,
    0xdfeb33c7u, 0x2d80b0c4u, 0x3ed04330u, 0xccbbc033u, 0xa24bb5a6u, 0x502036a5u,
    0x4370c551u, 0xb11b4652u, 0x65d122b9u, 0x97baa1bau, 0x84ea524eu, 0x7681d14du,
    0x2892ed69u, 0xdaf96e6au, 0xc9a99d9eu, 0x3bc21e9du, 0xef087a76u, 0x1d63f975u,
    0x0e330a81u, 0xfc588982u, 0xb21572c9u, 0x407ef1cau, 0x532e023eu, 0xa145813du,
    0x758fe5d6u, 0x87e466d5u, 0x94b49521u, 0x66df1622u, 0x38cc2a06u, 0xcaa7a905u,
    0xd9f75af1u, 0x2b9cd9f2u, 0xff56bd19u, 0x0d3d3e1au, 0x1e6dcdeeu, 0xec064eedu,
    0xc38d26c4u, 0x31e6a5c7u, 0x22b65633u, 0xd0ddd530u, 0x0417b1dbu, 0xf67c32d8u,
    0xe52cc12cu, 0x1747422fu, 0x49547e0bu, 0xbb3ffd08u, 0xa86f0efcu, 0x5a048dffu,
    0x8ecee914u, 0x7ca56a17u, 0x6ff599e3u, 0x9d9e1ae0u, 0xd3d3e1abu, 0x21b862a8u,
    0x32e8915cu, 0xc083125fu, 0x144976b4u, 0xe622f5b7u, 0xf5720643u, 0x07198540u,
    0x590ab964u, 0xab613a67u, 0xb831c993u, 0x4a5a4a90u, 0x9e902e7bu, 0x6cfbad78u,
    0x7fab5e8cu, 0x8dc0dd8fu, 0xe330a81au, 0x115b2b19u, 0x020bd8edu, 0xf0605beeu,
    0x24aa3f05u, 0xd6c1bc06u, 0xc5914ff2u, 0x37faccf1u, 0x69e9f0d5u, 0x9b8273d6u,
    0x88d28022u, 0x7ab90321u, 0xae7367cau, 0x5c18e4c9u, 0x4f48173du, 0xbd23943eu,
    0xf36e6f75u, 0x0105ec76u, 0x12551f82u, 0xe03e9c81u, 0x34f4f86au, 0xc69f7b69u,
    0xd5cf889du, 0x27a40b9eu, 0x79b737bau, 0x8bdcb4b9u, 0x988c474du, 0x6ae7c44eu,
    0xbe2da0a5u, 0x4c4623a6u, 0x5f16d052u, 0xad7d5351u
};

static uint32_t crc32_reflected(const uint32_t table[256], const void *data, size_t len)
{
    const uint8_t *bytes = data;
    uint32_t crc = 0xffffffffu;
    size_t i;

    for (i = 0; i < len; i++)
        crc = (crc >> 8) ^ table[(crc ^ bytes[i]) & 0xffu];
    return crc ^ 0xffffffffu;
}

uint32_t pkg_crc32(const void *data, size_t len)
{
    return crc32_reflected(crc32_ieee_table, data, len);
}

uint32_t pkg_crc32c(const void *data, size_t len)
{
    return crc32_reflected(crc32c_table, data, len);
}

/* --- RSA-3072 ---------------------------------------------------------------------
 *
 * The console decrypts these blocks with the matching private key, so all that is needed
 * here is the public half: EM ^ 65537 mod n. Limbs are 64-bit and little-endian; every
 * array is a fixed 48 limbs (384 bytes), so a payload thread can call this with no heap.
 * The modulus may be shorter, in which case its high limbs stay zero and the arithmetic
 * still works -- only the final big-endian output is cut to the modulus length.
 */
#define RSA_LIMBS (PKG_RSA_MAX_BYTES / 8)       /* 48 */

static void rsa_from_be(const uint8_t *bytes, size_t len, uint64_t out[RSA_LIMBS])
{
    size_t limbs = (len + 7) / 8;
    size_t i, j;

    memset(out, 0, RSA_LIMBS * sizeof out[0]);
    for (i = 0; i < limbs; i++) {
        size_t end = len - i * 8;               /* exclusive end of this chunk */
        size_t start = end >= 8 ? end - 8 : 0;
        uint64_t limb = 0;

        for (j = start; j < end; j++)
            limb = (limb << 8) | bytes[j];
        out[i] = limb;
    }
}

/* Exactly `len` big-endian bytes; `len` is at most 384. */
static void rsa_to_be(const uint64_t limbs[RSA_LIMBS], uint8_t *out, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++)
        out[len - 1 - i] = (uint8_t)(limbs[i / 8] >> (8 * (i % 8)));
}

/* a versus b over all limbs: <0, 0, >0. */
static int rsa_cmp(const uint64_t a[RSA_LIMBS], const uint64_t b[RSA_LIMBS])
{
    int i;

    for (i = RSA_LIMBS - 1; i >= 0; i--) {
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

/* a -= b in place; a must be at least b. The final borrow is dropped: add_mod relies on
 * the wrap when the sum carried past 2^3072 (the wrapped value is the wanted residue). */
static void rsa_sub_assign(uint64_t a[RSA_LIMBS], const uint64_t b[RSA_LIMBS])
{
    uint64_t borrow = 0;
    int i;

    for (i = 0; i < RSA_LIMBS; i++) {
        uint64_t diff = a[i] - b[i];
        uint64_t under = a[i] < b[i] ? 1u : 0u;
        uint64_t next = diff - borrow;

        under |= diff < borrow ? 1u : 0u;
        a[i] = next;
        borrow = under;
    }
}

/* (a + b) mod n, with a and b already < n. */
static void rsa_add_mod(uint64_t out[RSA_LIMBS], const uint64_t a[RSA_LIMBS],
                        const uint64_t b[RSA_LIMBS], const uint64_t n[RSA_LIMBS])
{
    uint64_t sum[RSA_LIMBS];
    uint64_t carry = 0;
    int i;

    for (i = 0; i < RSA_LIMBS; i++) {
        uint64_t low = a[i] + b[i];
        uint64_t high = low < a[i] ? 1u : 0u;
        uint64_t wrapped = low + carry;

        high += wrapped < low ? 1u : 0u;
        sum[i] = wrapped;
        carry = high;
    }
    if (carry != 0 || rsa_cmp(sum, n) >= 0)
        rsa_sub_assign(sum, n);
    memcpy(out, sum, sizeof sum);
}

/* a * b mod n by double-and-add over the bits of b, most significant first. Slow, and
 * deliberately the same shape as the Rust reference so both can be compared line by line. */
static void rsa_mul_mod(uint64_t out[RSA_LIMBS], const uint64_t a[RSA_LIMBS],
                        const uint64_t b[RSA_LIMBS], const uint64_t n[RSA_LIMBS])
{
    uint64_t acc[RSA_LIMBS];
    int i, bit;

    memset(acc, 0, sizeof acc);
    for (i = RSA_LIMBS - 1; i >= 0; i--) {
        for (bit = 63; bit >= 0; bit--) {
            rsa_add_mod(acc, acc, acc, n);
            if (((b[i] >> bit) & 1u) != 0)
                rsa_add_mod(acc, acc, a, n);
        }
    }
    memcpy(out, acc, sizeof acc);
}

/* base ^ exp mod n, square and multiply. */
static void rsa_pow_mod(uint64_t out[RSA_LIMBS], const uint64_t base[RSA_LIMBS],
                        uint64_t exp, const uint64_t n[RSA_LIMBS])
{
    uint64_t acc[RSA_LIMBS], rest;
    int bits = 0, bit;

    memset(acc, 0, sizeof acc);
    acc[0] = 1;
    for (rest = exp; rest != 0; rest >>= 1)
        bits++;
    for (bit = bits - 1; bit >= 0; bit--) {
        rsa_mul_mod(acc, acc, acc, n);
        if (((exp >> bit) & 1u) != 0)
            rsa_mul_mod(acc, acc, base, n);
    }
    memcpy(out, acc, sizeof acc);
}

int pkg_rsa_pkcs1_encrypt(const uint8_t *modulus, size_t modulus_len, const uint8_t *message,
                          size_t message_len, uint8_t out[PKG_RSA_MAX_BYTES])
{
    uint8_t block[PKG_RSA_MAX_BYTES];
    uint64_t n[RSA_LIMBS], m[RSA_LIMBS], c[RSA_LIMBS];
    size_t i;

    if (modulus == NULL || out == NULL)
        return -1;
    if (modulus_len < 11 || modulus_len > PKG_RSA_MAX_BYTES)
        return -1;
    if (message_len > modulus_len - 11)         /* 8 bytes of 0xFF plus 00 02 and 00 */
        return -1;
    if (message == NULL && message_len != 0)
        return -1;
    /* EME-PKCS1-v1_5: 00 02 FF..FF 00 || message. */
    memset(block, 0, modulus_len);
    block[1] = 0x02;
    for (i = 2; i < modulus_len - message_len - 1; i++)
        block[i] = 0xff;
    if (message_len != 0)
        memcpy(block + modulus_len - message_len, message, message_len);
    rsa_from_be(modulus, modulus_len, n);
    rsa_from_be(block, modulus_len, m);
    rsa_pow_mod(c, m, 65537, n);
    rsa_to_be(c, out, modulus_len);
    return 0;
}

/* METADATA_MODULUS from ps5upload-fpkg's keys.rs: the PKG metadata RSA-3072 public key,
 * big-endian. (It is passcode slot 3 of the console's key set.) */
static const uint8_t pkg_metadata_modulus[PKG_RSA_MAX_BYTES] = {
    0xab, 0x1d, 0xbd, 0x43, 0x39, 0x49, 0x33, 0x16, 0xa3, 0x5c, 0x40, 0x4e, 0x2c, 0x22, 0x97, 0xb8,
    0x33, 0x68, 0x5c, 0x1a, 0xd3, 0x54, 0xe8, 0xc5, 0xba, 0x78, 0x88, 0xd1, 0xb0, 0xfa, 0xf2, 0x5a,
    0x8f, 0x14, 0xaa, 0x06, 0x52, 0x8f, 0xa4, 0x65, 0x86, 0x6e, 0xd4, 0x23, 0x03, 0xd3, 0x00, 0x91,
    0x0b, 0xd9, 0xd8, 0x41, 0x01, 0xfe, 0x54, 0xc1, 0x2b, 0xfc, 0x4f, 0x7f, 0x9c, 0x3a, 0x7a, 0xc9,
    0x13, 0x33, 0xfd, 0x2c, 0xdc, 0xcb, 0x14, 0x00, 0x76, 0x1a, 0xde, 0x5c, 0x2e, 0xbc, 0xa0, 0x11,
    0x6d, 0x8c, 0x30, 0x4b, 0x8b, 0x47, 0xf3, 0x3c, 0x41, 0x37, 0x72, 0x84, 0x9e, 0x9e, 0x1d, 0x18,
    0x3b, 0x4d, 0x7b, 0xbc, 0x99, 0x4c, 0x37, 0xed, 0x78, 0x87, 0xd4, 0x86, 0x94, 0x23, 0x4b, 0x71,
    0xac, 0xcb, 0x4d, 0xb9, 0x50, 0x70, 0x33, 0x66, 0x18, 0x97, 0x6e, 0xd6, 0x7b, 0x1c, 0x40, 0x1a,
    0x21, 0x13, 0xd4, 0x39, 0x88, 0x03, 0x40, 0x49, 0x9f, 0x65, 0x6b, 0x7a, 0xee, 0xb3, 0x86, 0xc0,
    0x67, 0x98, 0xc2, 0xd1, 0x44, 0xeb, 0xb5, 0x84, 0xb5, 0x65, 0x7b, 0x28, 0xe2, 0x90, 0x94, 0x49,
    0x31, 0x79, 0x9b, 0x0b, 0x09, 0xb2, 0x71, 0xa1, 0xd9, 0x37, 0x0b, 0xfe, 0x4f, 0x84, 0xba, 0xcc,
    0x78, 0xea, 0x3c, 0x91, 0x7d, 0x30, 0x0d, 0x53, 0xd5, 0xc5, 0x6a, 0x34, 0x0b, 0x2b, 0x07, 0x56,
    0x08, 0x0f, 0x28, 0x32, 0x53, 0x63, 0xeb, 0x9b, 0xc8, 0x4e, 0xb9, 0x1d, 0x70, 0x46, 0x8e, 0xef,
    0x8b, 0xd4, 0xab, 0x30, 0x2f, 0x13, 0xf3, 0x00, 0x41, 0x70, 0x95, 0x79, 0xca, 0xa5, 0x4e, 0x8b,
    0xd7, 0x64, 0x23, 0x56, 0xec, 0x85, 0x23, 0x0a, 0x15, 0x14, 0xe0, 0x06, 0x67, 0x56, 0x84, 0x23,
    0x08, 0x1d, 0x64, 0x39, 0x96, 0x88, 0x33, 0xa5, 0x1c, 0x5b, 0x2f, 0xc7, 0xb6, 0xef, 0x00, 0x62,
    0x3f, 0xb7, 0x25, 0x89, 0x9a, 0x29, 0x67, 0xcb, 0xc1, 0x4c, 0xee, 0xae, 0xfe, 0x87, 0x47, 0x28,
    0x02, 0x95, 0xa3, 0x1c, 0x90, 0x89, 0x59, 0xb3, 0x7e, 0xce, 0xb0, 0x06, 0x41, 0x82, 0xc5, 0x33,
    0x66, 0x4d, 0xed, 0x63, 0x55, 0xff, 0x31, 0x3c, 0xf8, 0x2a, 0x89, 0x1a, 0x42, 0xdc, 0x88, 0x65,
    0x5f, 0xdd, 0xfe, 0x71, 0xe6, 0x50, 0xe5, 0x1b, 0x14, 0x90, 0xa8, 0x88, 0xce, 0x38, 0xd6, 0xfb,
    0x85, 0x0e, 0x20, 0xd1, 0x24, 0x08, 0xcd, 0xb0, 0xf0, 0xef, 0xab, 0x2f, 0xf1, 0x9f, 0x9a, 0x95,
    0x80, 0x2d, 0x43, 0x75, 0x60, 0xc0, 0xc9, 0x86, 0xc5, 0xf2, 0xcb, 0xb2, 0x0e, 0x2b, 0x89, 0x7f,
    0x6b, 0xcb, 0x67, 0xa5, 0x65, 0x7b, 0x47, 0x24, 0xdb, 0xda, 0x2c, 0xb3, 0x8f, 0xe2, 0x3d, 0x73,
    0x8c, 0xf2, 0x6f, 0x8c, 0xc0, 0x6e, 0x0f, 0x12, 0x21, 0xfe, 0x74, 0x0d, 0x0e, 0x36, 0x81, 0x71
};

const uint8_t *pkg_ps5_metadata_modulus(size_t *len)
{
    if (len != NULL)
        *len = sizeof pkg_metadata_modulus;
    return pkg_metadata_modulus;
}
