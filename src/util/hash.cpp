// ============================================================================
// PeDetect MVP - MD5 / SHA1 / SHA256 / CRC32 (bamsiz implementasyon)
// ============================================================================
#include "hash.h"
#include <cstring>
#include <cstdio>
#include <array>

namespace pedetect {

// ------------------------------------------------------------------ CRC32 --
static uint32_t crcTable[256];
static bool crcTableInit = false;
static void initCrcTable() {
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k)
            c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        crcTable[i] = c;
    }
    crcTableInit = true;
}
uint32_t crc32(const uint8_t* data, size_t len) {
    if (!crcTableInit) initCrcTable();
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i)
        c = crcTable[(c ^ data[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}
uint32_t crc32(const uint8_t* data, size_t len, uint32_t prevCrc) {
    if (!crcTableInit) initCrcTable();
    uint32_t c = prevCrc ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i)
        c = crcTable[(c ^ data[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

// -------------------------------------------------------------------- MD5 --
namespace md5impl {
struct Ctx {
    uint32_t a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
    uint64_t total = 0;
    uint8_t  buf[64];
    size_t   bufLen = 0;
};
inline uint32_t rol(uint32_t x, int r) { return (x << r) | (x >> (32 - r)); }
inline uint32_t F(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
inline uint32_t G(uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); }
inline uint32_t H(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
inline uint32_t I(uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); }

static const int S[64] = {7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
                          5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
                          4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
                          6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
static const int KIDX[64] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
                             1,6,11,0,5,10,15,4,9,14,3,8,13,2,7,12,
                             5,8,11,14,1,4,7,10,13,0,3,6,9,12,15,2,
                             0,7,14,5,12,3,10,1,8,15,6,13,4,11,2,9};

static const uint32_t T[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};

static void block(Ctx& ctx, const uint8_t* p) {
    uint32_t M[16];
    for (int i = 0; i < 16; ++i)
        M[i] = p[i*4] | (p[i*4+1]<<8) | (p[i*4+2]<<16) | (uint32_t(p[i*4+3])<<24);
    uint32_t a = ctx.a, b = ctx.b, c = ctx.c, d = ctx.d;
    for (int i = 0; i < 64; ++i) {
        uint32_t f; int g = KIDX[i];
        if (i < 16) f = F(b, c, d);
        else if (i < 32) f = G(b, c, d);
        else if (i < 48) f = H(b, c, d);
        else f = I(b, c, d);
        f = f + a + T[i] + M[g];
        a = d; d = c; c = b;
        b = b + rol(f, S[i]);
    }
    ctx.a += a; ctx.b += b; ctx.c += c; ctx.d += d;
}
static void update(Ctx& ctx, const uint8_t* data, size_t len) {
    ctx.total += len;
    while (len) {
        size_t take = 64 - ctx.bufLen;
        if (take > len) take = len;
        memcpy(ctx.buf + ctx.bufLen, data, take);
        ctx.bufLen += take; data += take; len -= take;
        if (ctx.bufLen == 64) { block(ctx, ctx.buf); ctx.bufLen = 0; }
    }
}
} // namespace md5impl

std::string md5Hex(const uint8_t* data, size_t len) {
    md5impl::Ctx ctx;
    uint64_t bits = len * 8;
    md5impl::update(ctx, data, len);
    uint8_t pad = 0x80;
    md5impl::update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx.bufLen != 56) md5impl::update(ctx, &zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; ++i) lenb[i] = uint8_t(bits >> (8 * i));
    memcpy(ctx.buf + 56, lenb, 8);
    md5impl::block(ctx, ctx.buf);
    uint8_t dig[16];
    uint32_t vals[4] = {ctx.a, ctx.b, ctx.c, ctx.d};
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j) dig[i*4+j] = uint8_t(vals[i] >> (8*j));
    char out[33];
    for (int i = 0; i < 16; ++i) sprintf(out + i*2, "%02x", dig[i]);
    return std::string(out, 32);
}

// ------------------------------------------------------------------- SHA1 --
namespace sha1impl {
struct Ctx {
    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    uint64_t total = 0;
    uint8_t  buf[64];
    size_t   bufLen = 0;
};
inline uint32_t rol(uint32_t x, int r) { return (x << r) | (x >> (32 - r)); }
static void block(Ctx& ctx, const uint8_t* p) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = (uint32_t(p[i*4])<<24) | (uint32_t(p[i*4+1])<<16) |
               (uint32_t(p[i*4+2])<<8) | uint32_t(p[i*4+3]);
    for (int i = 16; i < 80; ++i)
        w[i] = rol(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1);
    uint32_t a=ctx.h[0],b=ctx.h[1],c=ctx.h[2],d=ctx.h[3],e=ctx.h[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | (~b & d);      k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d;               k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else             { f = b ^ c ^ d;               k = 0xCA62C1D6; }
        uint32_t t = rol(a,5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    ctx.h[0]+=a; ctx.h[1]+=b; ctx.h[2]+=c; ctx.h[3]+=d; ctx.h[4]+=e;
}
static void update(Ctx& ctx, const uint8_t* data, size_t len) {
    ctx.total += len;
    while (len) {
        size_t take = 64 - ctx.bufLen;
        if (take > len) take = len;
        memcpy(ctx.buf + ctx.bufLen, data, take);
        ctx.bufLen += take; data += take; len -= take;
        if (ctx.bufLen == 64) { block(ctx, ctx.buf); ctx.bufLen = 0; }
    }
}
} // namespace sha1impl

std::string sha1Hex(const uint8_t* data, size_t len) {
    sha1impl::Ctx ctx;
    uint64_t bits = len * 8;
    sha1impl::update(ctx, data, len);
    uint8_t pad = 0x80;
    sha1impl::update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx.bufLen != 56) sha1impl::update(ctx, &zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; ++i) lenb[i] = uint8_t(bits >> (56 - 8*i));
    memcpy(ctx.buf + 56, lenb, 8);
    sha1impl::block(ctx, ctx.buf);
    uint8_t dig[20];
    for (int i = 0; i < 5; ++i)
        for (int j = 0; j < 4; ++j) dig[i*4+j] = uint8_t(ctx.h[i] >> (24 - 8*j));
    char out[41];
    for (int i = 0; i < 20; ++i) sprintf(out + i*2, "%02x", dig[i]);
    return std::string(out, 40);
}

// ----------------------------------------------------------------- SHA256 --
namespace sha256impl {
constexpr uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
inline uint32_t rol(uint32_t x, int r) { return (x << r) | (x >> (32 - r)); }
inline uint32_t roR(uint32_t x, int r) { return (x >> r) | (x << (32 - r)); }
struct Ctx {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint8_t  buf[64];
    size_t   bufLen = 0;
};
static void block(Ctx& ctx, const uint8_t* p) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = (uint32_t(p[i*4])<<24) | (uint32_t(p[i*4+1])<<16) |
               (uint32_t(p[i*4+2])<<8) | uint32_t(p[i*4+3]);
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = roR(w[i-15],7) ^ roR(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = roR(w[i-2],17) ^ roR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=ctx.h[0],b=ctx.h[1],c=ctx.h[2],d=ctx.h[3];
    uint32_t e=ctx.h[4],f=ctx.h[5],g=ctx.h[6],hh=ctx.h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = roR(e,6) ^ roR(e,11) ^ roR(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = roR(a,2) ^ roR(a,13) ^ roR(a,22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx.h[0]+=a; ctx.h[1]+=b; ctx.h[2]+=c; ctx.h[3]+=d;
    ctx.h[4]+=e; ctx.h[5]+=f; ctx.h[6]+=g; ctx.h[7]+=hh;
}
static void update(Ctx& ctx, const uint8_t* data, size_t len) {
    while (len) {
        size_t take = 64 - ctx.bufLen;
        if (take > len) take = len;
        memcpy(ctx.buf + ctx.bufLen, data, take);
        ctx.bufLen += take; data += take; len -= take;
        if (ctx.bufLen == 64) { block(ctx, ctx.buf); ctx.bufLen = 0; }
    }
}
} // namespace sha256impl

std::string sha256Hex(const uint8_t* data, size_t len) {
    sha256impl::Ctx ctx;
    uint64_t bits = len * 8;
    sha256impl::update(ctx, data, len);
    uint8_t pad = 0x80;
    sha256impl::update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx.bufLen != 56) sha256impl::update(ctx, &zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; ++i) lenb[i] = uint8_t(bits >> (56 - 8*i));
    memcpy(ctx.buf + 56, lenb, 8);
    sha256impl::block(ctx, ctx.buf);
    uint8_t dig[32];
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 4; ++j) dig[i*4+j] = uint8_t(ctx.h[i] >> (24 - 8*j));
    char out[65];
    for (int i = 0; i < 32; ++i) sprintf(out + i*2, "%02x", dig[i]);
    return std::string(out, 64);
}

} // namespace pedetect
