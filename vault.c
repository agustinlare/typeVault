// Formats (all integers little endian, shared with tools/typevault.py):
//  Records : name\0 secret\0 layout('U'|'E')\0 ... ; an empty name ends the list.
//  Import  : "TVI1" salt[16] nonce[16] ct[n] tag[32]
//            k = stretch(pin, salt); ke = SHA256("enc"||k); km = SHA256("mac"||k)
//            ct = records XOR keystream, keystream block i = SHA256(ke||nonce||u32le(i))
//            tag = HMAC-SHA256(km, everything before tag)
//  Vault   : "TVV1" salt[16] iv[16] ct[16*m]   (AES-256-CBC, plaintext "TVOK"||records||0-pad)
//            key = AES_enclave_unique_key(stretch(pin, salt))  -> only opens on this Flipper
#include "vault.h"
#include <furi.h>
#include <furi_hal.h>
#include <storage/storage.h>
#include <string.h>

#define DIR_PATH "/ext/apps_data/typevault"
#define VAULT_PATH DIR_PATH "/vault.tv"
#define TMP_PATH DIR_PATH "/vault.tv.tmp"
#define IMPORT_PATH DIR_PATH "/import.tvi"
#define STRETCH_ITER 1 // no PIN, nothing secret to stretch; keep equal to ITER in tools/typevault.py
#define BUF_MAX 4096


// Own SHA-256: Momentum does not export mbedtls_sha256_* to apps.
typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t total;
    size_t fill;
} Sha;

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(Sha* s, const uint8_t* p) {
    uint32_t w[16];
    uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
    uint32_t e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
    for(int i = 0; i < 64; i++) {
        uint32_t x;
        if(i < 16) {
            x = (uint32_t)p[4 * i] << 24 | p[4 * i + 1] << 16 | p[4 * i + 2] << 8 | p[4 * i + 3];
        } else {
            uint32_t w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            x = w[i & 15] + (ROR(w15, 7) ^ ROR(w15, 18) ^ (w15 >> 3)) + w[(i + 9) & 15] +
                (ROR(w2, 17) ^ ROR(w2, 19) ^ (w2 >> 10));
        }
        w[i & 15] = x;
        uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + x;
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    s->h[0] += a, s->h[1] += b, s->h[2] += c, s->h[3] += d;
    s->h[4] += e, s->h[5] += f, s->h[6] += g, s->h[7] += h;
}

static void sha_init(Sha* s) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->h, iv, 32);
    s->total = 0;
    s->fill = 0;
}

static void sha_update(Sha* s, const uint8_t* d, size_t n) {
    s->total += n;
    while(n) {
        size_t c = MIN(n, 64 - s->fill);
        memcpy(s->buf + s->fill, d, c);
        s->fill += c, d += c, n -= c;
        if(s->fill == 64) sha_block(s, s->buf), s->fill = 0;
    }
}

static void sha_final(Sha* s, uint8_t out[32]) {
    uint64_t bits = s->total * 8;
    uint8_t pad = 0x80, z = 0;
    sha_update(s, &pad, 1);
    while(s->fill != 56) sha_update(s, &z, 1);
    uint8_t len[8];
    for(int i = 0; i < 8; i++) len[i] = bits >> (56 - 8 * i);
    sha_update(s, len, 8);
    for(int i = 0; i < 8; i++)
        out[4 * i] = s->h[i] >> 24, out[4 * i + 1] = s->h[i] >> 16, out[4 * i + 2] = s->h[i] >> 8,
        out[4 * i + 3] = s->h[i];
}

typedef struct {
    const uint8_t* p;
    size_t n;
} Part;

static void sha256_parts(const Part* parts, int count, uint8_t out[32]) {
    Sha c;
    sha_init(&c);
    for(int i = 0; i < count; i++) sha_update(&c, parts[i].p, parts[i].n);
    sha_final(&c, out);
}

// shortcut: iterated SHA-256 (no Argon2/scrypt on the Flipper); upgrade if memory-hard KDF becomes available
static void stretch(const char* pin, const uint8_t salt[16], uint8_t k[32]) {
    Part a[2] = {{(const uint8_t*)pin, strlen(pin)}, {salt, 16}};
    sha256_parts(a, 2, k);
    Sha c;
    for(int i = 0; i < STRETCH_ITER; i++) {
        sha_init(&c);
        sha_update(&c, k, 32);
        sha_update(&c, salt, 16);
        sha_final(&c, k);
    }
}

static void sub_key(const char* label, const uint8_t k[32], uint8_t out[32]) {
    Part a[2] = {{(const uint8_t*)label, 3}, {k, 32}};
    sha256_parts(a, 2, out);
}

static void hmac(const uint8_t key[32], const uint8_t* msg, size_t len, uint8_t out[32]) {
    uint8_t pad[64], inner[32];
    memset(pad, 0x36, 64);
    for(int i = 0; i < 32; i++) pad[i] ^= key[i];
    Part a[2] = {{pad, 64}, {msg, len}};
    sha256_parts(a, 2, inner);
    memset(pad, 0x5c, 64);
    for(int i = 0; i < 32; i++) pad[i] ^= key[i];
    Part b[2] = {{pad, 64}, {inner, 32}};
    sha256_parts(b, 2, out);
}

static bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t d = 0;
    for(size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

static void keystream_xor(const uint8_t ke[32], const uint8_t nonce[16], uint8_t* buf, size_t n) {
    for(size_t off = 0, i = 0; off < n; off += 32, i++) {
        uint8_t ctr[4] = {i, i >> 8, i >> 16, i >> 24}, ks[32];
        Part a[3] = {{ke, 32}, {nonce, 16}, {ctr, 4}};
        sha256_parts(a, 3, ks);
        for(size_t j = 0; j < 32 && off + j < n; j++) buf[off + j] ^= ks[j];
    }
}

static bool read_file(const char* path, uint8_t* buf, size_t max, size_t* len) {
    Storage* s = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(s);
    bool ok = false;
    if(storage_file_open(f, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        uint64_t sz = storage_file_size(f);
        if(sz <= max) {
            *len = storage_file_read(f, buf, sz);
            ok = (*len == sz);
        }
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
    return ok;
}

static bool parse_records(TvVault* v, const uint8_t* p, size_t n, bool merge) {
    const uint8_t* end = p + n;
    while(p < end && *p) {
        const char* name = (const char*)p;
        size_t nl = strnlen(name, end - p);
        if(p + nl + 1 >= end || nl >= TV_NAME) return false;
        const char* secret = name + nl + 1;
        size_t sl = strnlen(secret, end - (const uint8_t*)secret);
        if((const uint8_t*)secret + sl + 2 >= end || sl >= TV_SECRET) return false;
        char lay = secret[sl + 1];
        if(secret[sl + 2] != 0 || (lay != 'U' && lay != 'E')) return false;

        int idx = -1;
        if(merge)
            for(int i = 0; i < v->n; i++)
                if(!strcmp(v->e[i].name, name)) idx = i;
        if(idx < 0) {
            if(v->n >= TV_MAX) return false;
            idx = v->n++;
        }
        strcpy(v->e[idx].name, name);
        strcpy(v->e[idx].secret, secret);
        v->e[idx].layout = (lay == 'U') ? TvLayoutUS : TvLayoutES;
        p = (const uint8_t*)secret + sl + 3;
    }
    return true;
}

// Chip-bound key: AES with this Flipper's unique key over the stretched PIN.
static bool device_key(const uint8_t k[32], uint8_t out[32]) {
    static const uint8_t zero_iv[16] = {0};
    if(!furi_hal_crypto_enclave_ensure_key(FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT)) return false;
    if(!furi_hal_crypto_enclave_load_key(FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT, zero_iv))
        return false;
    bool ok = furi_hal_crypto_encrypt(k, out, 32);
    furi_hal_crypto_enclave_unload_key(FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT);
    return ok;
}

bool tv_import_exists(void) {
    Storage* s = furi_record_open(RECORD_STORAGE);
    bool r = storage_file_exists(s, IMPORT_PATH);
    furi_record_close(RECORD_STORAGE);
    return r;
}

TvResult tv_vault_open(TvVault* v, const char* pin) {
    memset(v, 0, sizeof(*v));
    uint8_t* buf = malloc(BUF_MAX);
    size_t len = 0;
    TvResult r = TvNoVault;

    Storage* s = furi_record_open(RECORD_STORAGE);
    bool exists = storage_file_exists(s, VAULT_PATH);
    // Power lost while saving, between removing the old file and the rename: only the tmp is left.
    bool recover = !exists && storage_file_exists(s, TMP_PATH);
    furi_record_close(RECORD_STORAGE);

    if(exists || recover) {
        r = TvIoError;
        if(read_file(recover ? TMP_PATH : VAULT_PATH, buf, BUF_MAX, &len) && len >= 52 &&
           !memcmp(buf, "TVV1", 4) && (len - 36) % 16 == 0) {
            r = TvBadPin;
            uint8_t k[32], kf[32];
            memcpy(v->salt, buf + 4, 16);
            v->has_salt = true;
            stretch(pin, v->salt, k);
            if(!device_key(k, kf)) {
                r = TvIoError;
            } else if(furi_hal_crypto_load_key(kf, buf + 20)) {
                size_t n = len - 36;
                uint8_t* pt = malloc(n);
                bool ok = furi_hal_crypto_decrypt(buf + 36, pt, n);
                furi_hal_crypto_unload_key();
                if(ok && !memcmp(pt, "TVOK", 4) && parse_records(v, pt + 4, n - 4, false)) r = TvOk;
                memset(pt, 0, n);
                free(pt);
            }
            memset(k, 0, 32);
            memset(kf, 0, 32);
        }
    }
    memset(buf, 0, BUF_MAX);
    free(buf);
    if(recover) {
        if(r == TvOk) {
            s = furi_record_open(RECORD_STORAGE);
            // The next save overwrites the tmp, so do not go on with it as the only copy.
            if(storage_common_rename(s, TMP_PATH, VAULT_PATH) != FSE_OK) r = TvIoError;
            furi_record_close(RECORD_STORAGE);
        } else {
            r = TvNoVault; // half-written first import: import.tvi is still there
        }
    }
    if(r != TvOk) tv_vault_wipe(v);
    return r;
}

TvResult tv_vault_save(TvVault* v, const char* pin) {
    if(!v->has_salt) {
        furi_hal_random_fill_buf(v->salt, 16);
        v->has_salt = true;
    }
    uint8_t* buf = malloc(BUF_MAX);
    memcpy(buf, "TVV1", 4);
    memcpy(buf + 4, v->salt, 16);
    furi_hal_random_fill_buf(buf + 20, 16);

    uint8_t* pt = calloc(1, BUF_MAX);
    size_t n = 0;
    memcpy(pt, "TVOK", 4);
    n = 4;
    for(int i = 0; i < v->n; i++) {
        const TvEntry* e = &v->e[i];
        n += snprintf((char*)pt + n, BUF_MAX - n, "%s%c%s%c%c%c", e->name, 0, e->secret, 0,
                      e->layout == TvLayoutUS ? 'U' : 'E', 0);
    }
    n = (n + 16) & ~15u; // always leaves at least one 0 byte as list terminator
    bool ok = false;
    TvResult res = TvErrCrypto;
    if(n + 36 <= BUF_MAX) {
        uint8_t k[32], kf[32];
        stretch(pin, v->salt, k);
        if(device_key(k, kf) && furi_hal_crypto_load_key(kf, buf + 20)) {
            ok = furi_hal_crypto_encrypt(pt, buf + 36, n);
            furi_hal_crypto_unload_key();
        }
        memset(k, 0, 32);
        memset(kf, 0, 32);
    }
    if(ok) {
        res = TvErrWrite;
        Storage* s = furi_record_open(RECORD_STORAGE);
        storage_simply_mkdir(s, DIR_PATH);
        File* f = storage_file_alloc(s);
        ok = storage_file_open(f, TMP_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS) &&
             storage_file_write(f, buf, n + 36) == n + 36;
        ok = storage_file_close(f) && ok; // close flushes: do not drop the old vault if it fails
        storage_file_free(f);
        if(ok) {
            storage_common_remove(s, VAULT_PATH);
            ok = storage_common_rename(s, TMP_PATH, VAULT_PATH) == FSE_OK;
        }
        furi_record_close(RECORD_STORAGE);
        if(ok) res = TvOk;
    }
    memset(pt, 0, BUF_MAX);
    free(pt);
    free(buf);
    return res;
}

static void wipe_import(void) {
    Storage* s = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(s);
    if(storage_file_open(f, IMPORT_PATH, FSAM_WRITE, FSOM_OPEN_EXISTING)) {
        uint64_t sz = storage_file_size(f);
        uint8_t zeros[64] = {0};
        storage_file_seek(f, 0, true);
        for(uint64_t w = 0; w < sz; w += sizeof(zeros))
            storage_file_write(f, zeros, MIN(sizeof(zeros), sz - w));
        storage_file_sync(f);
    }
    storage_file_close(f);
    storage_file_free(f);
    storage_common_remove(s, IMPORT_PATH); // SD wear leveling may keep old blocks: the file is PIN-encrypted
    furi_record_close(RECORD_STORAGE);
}

TvResult tv_vault_import(TvVault* v, const char* pin) {
    uint8_t* buf = malloc(BUF_MAX);
    size_t len = 0;
    TvResult r = TvErrRead;
    if(read_file(IMPORT_PATH, buf, BUF_MAX, &len) && len > 68 && !memcmp(buf, "TVI1", 4)) {
        r = TvBadPin;
        size_t n = len - 68;
        uint8_t k[32], ke[32], km[32], tag[32];
        stretch(pin, buf + 4, k);
        sub_key("enc", k, ke);
        sub_key("mac", k, km);
        hmac(km, buf, len - 32, tag);
        if(ct_equal(tag, buf + len - 32, 32)) {
            keystream_xor(ke, buf + 20, buf + 36, n);
            TvVault* merged = malloc(sizeof(TvVault)); // too big for the 8 KB app stack
            *merged = *v;
            if(parse_records(merged, buf + 36, n, true)) {
                r = tv_vault_save(merged, pin);
                if(r == TvOk) {
                    *v = *merged;
                    wipe_import();
                }
            } else {
                r = TvErrParse;
            }
            memset(merged, 0, sizeof(TvVault));
            free(merged);
        }
        memset(k, 0, 32);
        memset(ke, 0, 32);
        memset(km, 0, 32);
    }
    memset(buf, 0, BUF_MAX);
    free(buf);
    return r;
}

void tv_vault_wipe(TvVault* v) {
    memset(v, 0, sizeof(*v));
}
